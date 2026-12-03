package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 内网授权接口必须绕过面板鉴权（api_key 已配置时也不返回 401），
// 同时面板原有路由的鉴权行为保持不变。
func TestInternalOAuthBypassesPanelAuthOnly(t *testing.T) {
	p := newTestPanel()

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/oauth/poll?state=missing", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("internal poll: code=%d want 404 (reached handler), body=%s", rec.Code, rec.Body.String())
	}

	for _, path := range []string{"/panel/api/login/poll?state=x", "/panel/api/login/start"} {
		rec := httptest.NewRecorder()
		method := "GET"
		if path == "/panel/api/login/start" {
			method = "POST"
		}
		p.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("panel %s: code=%d want 401", path, rec.Code)
		}
	}
}

// 预检请求必须返回 204 + CORS 头（aistaff 前端跨域直连场景）。
func TestInternalOAuthCORSPreflight(t *testing.T) {
	p := newTestPanel()
	for _, path := range []string{"/internal/v1/oauth/start", "/internal/v1/oauth/poll"} {
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, httptest.NewRequest("OPTIONS", path, nil))
		if rec.Code != http.StatusNoContent {
			t.Errorf("%s: code=%d want 204", path, rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("%s: allow-origin=%q want *", path, got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Methods"); got == "" {
			t.Errorf("%s: missing allow-methods", path)
		}
	}
}

// poll 成功后结果在 loginResultTTL 内可重复读取：aistaff 5s 轮询的重试/并发
// 请求不会因为 state 已被删除而拿到 404。
func TestInternalOAuthPollDoneIsIdempotent(t *testing.T) {
	p := newTestPanel()
	p.logins["s-done"] = &loginSession{
		created:     time.Now(),
		realm:       "cn",
		userID:      "aistaff-u1",
		done:        true,
		completedAt: time.Now(),
		result: map[string]any{
			"done":            true,
			"uid":             "wb-uid-1",
			"nickname":        "Alice",
			"realm":           "cn",
			"user_id":         "aistaff-u1",
			"credits":         int64(9),
			"credits_total":   int64(10),
			"checkin_message": "",
		},
	}

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/oauth/poll?state=s-done", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("poll #%d: code=%d want 200, body=%s", i+1, rec.Code, rec.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("poll #%d: decode: %v", i+1, err)
		}
		if got["done"] != true {
			t.Errorf("poll #%d: done=%v want true", i+1, got["done"])
		}
		if got["uid"] != "wb-uid-1" {
			t.Errorf("poll #%d: uid=%v", i+1, got["uid"])
		}
		if got["user_id"] != "aistaff-u1" {
			t.Errorf("poll #%d: user_id=%v want aistaff-u1", i+1, got["user_id"])
		}
	}

	p.loginMu.Lock()
	_, kept := p.logins["s-done"]
	p.loginMu.Unlock()
	if !kept {
		t.Error("completed session should be kept during loginResultTTL")
	}
}

// 同一 state 并发轮询时，后到者返回 processing，不重复打上游。
func TestInternalOAuthPollConcurrentReturnsProcessing(t *testing.T) {
	p := newTestPanel()
	p.logins["s-busy"] = &loginSession{created: time.Now(), realm: "cn", polling: true}

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/oauth/poll?state=s-busy", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d want 200", rec.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["done"] != false {
		t.Errorf("done=%v want false", got["done"])
	}
	if got["message"] != "processing" {
		t.Errorf("message=%v want processing", got["message"])
	}

	p.loginMu.Lock()
	busy := p.logins["s-busy"].polling
	p.loginMu.Unlock()
	if !busy {
		t.Error("polling flag must not be cleared by a rejected concurrent poll")
	}
}

// 超时会话返回 404 并被回收，与历史行为一致。
func TestInternalOAuthPollExpired(t *testing.T) {
	p := newTestPanel()
	p.logins["s-old"] = &loginSession{created: time.Now().Add(-loginTTL - time.Minute), realm: "cn"}

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/oauth/poll?state=s-old", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("code=%d want 404, body=%s", rec.Code, rec.Body.String())
	}
	p.loginMu.Lock()
	_, kept := p.logins["s-old"]
	p.loginMu.Unlock()
	if kept {
		t.Error("expired session should be deleted")
	}
}

// 回收策略：完成结果只留 loginResultTTL，未完成只留 loginTTL，轮询中的不回收。
func TestPruneLoginsWindows(t *testing.T) {
	p := newTestPanel()
	p.logins["fresh-done"] = &loginSession{done: true, completedAt: time.Now()}
	p.logins["old-done"] = &loginSession{done: true, completedAt: time.Now().Add(-loginResultTTL - time.Second)}
	p.logins["expired"] = &loginSession{created: time.Now().Add(-loginTTL - time.Second)}
	p.logins["busy"] = &loginSession{created: time.Now().Add(-loginTTL - time.Second), polling: true}

	p.loginMu.Lock()
	p.pruneLoginsLocked()
	p.loginMu.Unlock()

	for name, want := range map[string]bool{
		"fresh-done": true,
		"old-done":   false,
		"expired":    false,
		"busy":       true,
	} {
		if _, ok := p.logins[name]; ok != want {
			t.Errorf("session %q kept=%v want %v", name, ok, want)
		}
	}
}

// aistaff 入口必须带 user_id：账号要绑定到具体的人；面板入口不受影响。
func TestInternalOAuthStartRequiresUserID(t *testing.T) {
	p := newTestPanel()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/internal/v1/oauth/start", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code=%d want 400, body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "user_id") {
		t.Errorf("error should mention user_id, body=%s", rec.Body.String())
	}
}

func TestLoginStartParams(t *testing.T) {
	cases := []struct {
		body      string
		wantRealm string
		wantUser  string
	}{
		{`{"user_id":"u-1"}`, "cn", "u-1"},
		{`{"user_id":123}`, "cn", "123"},
		{`{"realm":"global","user_id":"alice"}`, "global", "alice"},
		{`{}`, "cn", ""},
		{`not-json`, "cn", ""},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/internal/v1/oauth/start", strings.NewReader(c.body))
		realm, user := loginStartParams(r)
		if realm != c.wantRealm || user != c.wantUser {
			t.Errorf("body=%s: got (%q,%q) want (%q,%q)", c.body, realm, user, c.wantRealm, c.wantUser)
		}
	}
}

func TestNormalizeUserID(t *testing.T) {
	if got := normalizeUserID("  alice\n\t"); got != "alice" {
		t.Errorf("normalizeUserID whitespace=%q want alice", got)
	}
	long := make([]rune, 200)
	for i := range long {
		long[i] = 'a'
	}
	if got := []rune(normalizeUserID(string(long))); len(got) != 128 {
		t.Errorf("normalizeUserID long len=%d want 128", len(got))
	}
}
