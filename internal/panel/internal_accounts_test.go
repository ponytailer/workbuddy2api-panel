package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/pool"
)

// 内网账号接口：aistaff 靠它判断「已绑定的号还在不在」以及「解绑要真正删号」。
func TestInternalAccountStatusAndRemove(t *testing.T) {
	pl := pool.New("")
	dir := t.TempDir()
	fp := filepath.Join(dir, "workbuddy-uid-1.json")
	if err := os.WriteFile(fp, []byte(`{"uid":"uid-1"}`), 0o600); err != nil {
		t.Fatalf("seed auth file: %v", err)
	}
	pl.Add(&auth.Auth{UID: "uid-1", Nickname: "Alice", FilePath: fp})

	// APIKey 非空：证明这两条内网路由不走面板鉴权。
	p := New(Config{Version: "test", APIKey: "test-key", Pool: pl})

	get := func(uid string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/accounts/"+uid, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: code=%d body=%s", uid, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("GET %s: decode: %v", uid, err)
		}
		return body
	}

	body := get("uid-1")
	if body["exists"] != true {
		t.Fatalf("exists=%v want true (body=%v)", body["exists"], body)
	}
	if body["nickname"] != "Alice" {
		t.Errorf("nickname=%v want Alice", body["nickname"])
	}
	if body["realm"] != "cn" {
		t.Errorf("realm=%v want cn", body["realm"])
	}

	// 不存在不算错误：调用方不该把「号没了」当成授权 state 过期。
	if got := get("uid-missing"); got["exists"] != false {
		t.Errorf("missing exists=%v want false", got["exists"])
	}

	// 非法 uid 拒绝（避免拼路径 / 污染日志）。
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("GET", "/internal/v1/accounts/..%2fevil", nil))
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
		t.Errorf("invalid uid: code=%d want 400/404", rec.Code)
	}

	// DELETE：出池 + 删文件
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("DELETE", "/internal/v1/accounts/uid-1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var del map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &del)
	if del["removed"] != true {
		t.Errorf("removed=%v want true", del["removed"])
	}
	if _, ok := pl.AccountStatus("uid-1"); ok {
		t.Error("账号仍在池中")
	}
	if _, err := os.Stat(fp); !os.IsNotExist(err) {
		t.Errorf("凭证文件未删除: err=%v", err)
	}

	// 幂等：重复删除返回 200 + removed=false，不报 404。
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("DELETE", "/internal/v1/accounts/uid-1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE again: code=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &del)
	if del["removed"] != false {
		t.Errorf("second removed=%v want false", del["removed"])
	}
}

// 删除接口的预检必须放行 DELETE 方法，否则浏览器跨域预检通不过。
func TestInternalAccountPreflightAllowsDelete(t *testing.T) {
	p := New(Config{Version: "test", APIKey: "test-key", Pool: pool.New("")})
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("OPTIONS", "/internal/v1/accounts/uid-1", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight: code=%d want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, "DELETE") {
		t.Errorf("allow-methods=%q want contains DELETE", got)
	}
}
