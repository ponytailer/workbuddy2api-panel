// login.go 面板内嵌的 WorkBuddy CN OAuth 设备授权流程（cmd/login 的进程内移植）。
//
//	POST /panel/api/login/start → 拿 state+authUrl，state 存进程内（不再落 /tmp，
//	  原方案在 Windows 上不可用），返回授权 URL；
//	GET  /panel/api/login/poll   → 面板前端每 3s 轮询本接口；未完成返回 done=false，
//	  完成后取 uid/nickname、凭证落盘 auths/workbuddy-<uid>.json、热加载进池
//	  （pool.Add + Revive），并顺带签到 + 余额刷新 —— 免重启加载新账号。
//
// 无 PKCE（workbuddy 设备流由服务端签发 state），请求头与上游端点与 cmd/login 保持一致。
package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/linguo2625469/workbuddy2api-panel/internal/auth"
)

const (
	upstreamBaseCN      = "https://copilot.tencent.com"
	upstreamBaseGlobal  = "https://www.workbuddy.ai"
	clientUA            = "CLI/2.63.2 CodeBuddy/2.63.2"
	originRefererCN     = "https://www.codebuddy.cn"
	originRefererGlobal = "https://www.workbuddy.ai"
)

// loginEndpoints 按 realm 返回设备授权三端点（auth/state、token、account）+ Origin。
// realm=="global" → 国际版（workbuddy.ai 同域）；cn/非法/缺省 → CN（零回归）。
func loginEndpoints(realm string) (state, token, account, origin string) {
	if realm == "global" {
		base := upstreamBaseGlobal
		return base + "/v2/plugin/auth/state?platform=CLI",
			base + "/v2/plugin/auth/token?state=",
			base + "/v2/plugin/login/account?state=",
			originRefererGlobal
	}
	base := upstreamBaseCN
	return base + "/v2/plugin/auth/state?platform=CLI",
		base + "/v2/plugin/auth/token?state=",
		base + "/v2/plugin/login/account?state=",
		originRefererCN
}

// loginHTTP 设备授权专用 client：短超时、无 cookie（每请求携带 state，无会话态）。
var loginHTTP = &http.Client{Timeout: 30 * time.Second}

func commonHeaders(req *http.Request, origin string) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", origin+"/")
	req.Header.Set("User-Agent", clientUA)
}

// validUID 校验上游返回的 uid 是否可安全用于拼文件名。
// 只放行字母、数字、下划线、连字符（腾讯侧 uid 实测为 UUID 形态），
// 长度上限 64 兜底异常超长串；拒绝 . / \ 等路径字符与空串。
func validUID(uid string) bool {
	if uid == "" || len(uid) > 64 {
		return false
	}
	for _, c := range uid {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// apiEnvelope 与 upstream 同形：{code,msg,data}，code!=0 视为业务错误。
type apiEnvelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

// doJSON 发一次 JSON 请求并解信封。origin 为 Origin/Referer 基础域（随 realm 切）。
func doJSON(method, fullURL, bearer string, body io.Reader, origin string) (json.RawMessage, int, error) {
	req, err := http.NewRequest(method, fullURL, body)
	if err != nil {
		return nil, 0, err
	}
	commonHeaders(req, origin)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := loginHTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("http_error: upstream %d", resp.StatusCode)
	}
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("parse failed: %w", err)
	}
	if env.Code != 0 {
		return nil, resp.StatusCode, fmt.Errorf("code=%d msg=%s", env.Code, env.Msg)
	}
	return env.Data, resp.StatusCode, nil
}

// loginStart 发起设备授权：POST auth/state 拿授权 URL。
// body 可带 {"realm":"global","user_id":"aistaff-user"}（缺省 cn / 空 user_id）；
// state 会话记 realm 与 user_id，poll 完成后原样回显 user_id，供 aistaff 建立绑定关系。
func (p *Panel) loginStart(w http.ResponseWriter, r *http.Request) {
	realm, userID := loginStartParams(r)
	// aistaff 走内网入口时必须带 user_id：账号要绑定到具体的人，否则完成回调
	// 无法建立归属关系。面板入口不要求（面板是单管理员视角）。
	if userID == "" && strings.HasPrefix(r.URL.Path, "/internal/") {
		writeErr(w, http.StatusBadRequest, "missing user_id（aistaff 需传当前用户标识）")
		return
	}
	epState, _, _, origin := loginEndpoints(realm)
	data, status, err := doJSON(http.MethodPost, epState, "", bytes.NewReader([]byte("{}")), origin)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("auth state (upstream %d): %v", status, err))
		return
	}
	var st struct {
		State   string `json:"state"`
		AuthURL string `json:"authUrl"`
	}
	if err := json.Unmarshal(data, &st); err != nil || st.State == "" || st.AuthURL == "" {
		writeErr(w, http.StatusBadGateway, "auth state: missing state or authUrl")
		return
	}
	p.loginMu.Lock()
	// 顺手回收过期会话，防"开弹窗走开"的 state 滞留。
	p.pruneLoginsLocked()
	p.logins[st.State] = &loginSession{created: time.Now(), realm: realm, userID: userID}
	p.loginMu.Unlock()
	log.Printf("panel: 发起 OAuth 添加账号 realm=%s user=%q（state=%s...）", realm, userID, st.State[:min(8, len(st.State))])
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"url":        st.AuthURL,
		"state":      st.State,
		"realm":      realm,
		"expires_in": int(loginTTL.Seconds()),
	})
}

// loginStartParams 解析 start 请求体：realm 只认 global（其余回落 cn）；
// user_id 兼容字符串与数字两种写法（aistaff 的用户标识可能是 "u123"，也可能是 123）。
func loginStartParams(r *http.Request) (realm, userID string) {
	realm = "cn"
	if r.Body == nil {
		return realm, ""
	}
	var reqBody struct {
		Realm  string          `json:"realm"`
		UserID json.RawMessage `json:"user_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&reqBody); err != nil {
		return realm, ""
	}
	if reqBody.Realm == "global" {
		realm = "global"
	}
	if len(reqBody.UserID) == 0 {
		return realm, ""
	}
	var s string
	if err := json.Unmarshal(reqBody.UserID, &s); err == nil {
		return realm, normalizeUserID(s)
	}
	var n json.Number
	if err := json.Unmarshal(reqBody.UserID, &n); err == nil {
		return realm, normalizeUserID(n.String())
	}
	return realm, ""
}

// normalizeUserID 清洗调用方用户标识：去首尾空白、剔除控制字符、限长 128 字符。
// user_id 只用于回显/日志，不参与任何路径拼接或路由，这里仅做防御性收敛。
func normalizeUserID(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 128 {
		s = string(r[:128])
	}
	return s
}

// pruneLoginsLocked 回收过期/已完成的授权会话。调用方必须已持 p.loginMu。
func (p *Panel) pruneLoginsLocked() {
	now := time.Now()
	for s, sess := range p.logins {
		// 正在轮询的会话不回收：pollLoginOnce 完成后还会回写 done/result。
		if sess.polling {
			continue
		}
		if sess.done {
			if now.Sub(sess.completedAt) > loginResultTTL {
				delete(p.logins, s)
			}
			continue
		}
		if now.Sub(sess.created) > loginTTL {
			delete(p.logins, s)
		}
	}
}

// loginPoll 轮询登录态。未完成 → {done:false}；完成 → 建凭证、落盘、热加载、签到。
//
// 幂等设计：成功结果在 loginResultTTL 内缓存，同一 state 重复 poll 返回同一份
// 结果（不再 404）；同一 state 的并发 poll 由 polling 标记串行化，后到者拿
// {done:false,message:"processing"}，下一个 5s 周期自然读到缓存结果。
func (p *Panel) loginPoll(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		writeErr(w, http.StatusBadRequest, "missing state")
		return
	}

	p.loginMu.Lock()
	// 轮询路径也顺带回收：aistaff 高频轮询时，过期/已完成会话不会一直滞留内存。
	p.pruneLoginsLocked()
	sess := p.logins[state]
	if sess == nil {
		p.loginMu.Unlock()
		writeErr(w, http.StatusNotFound, "unknown or expired state（请重新发起添加账号）")
		return
	}
	if sess.done {
		res := sess.result
		p.loginMu.Unlock()
		writeJSON(w, http.StatusOK, res)
		return
	}
	if sess.polling {
		p.loginMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"done": false, "message": "processing"})
		return
	}
	if time.Since(sess.created) > loginTTL {
		delete(p.logins, state)
		p.loginMu.Unlock()
		// 与历史行为保持一致：过期 state 统一按 404 返回，不新增状态码，
		// 避免影响面板前端既有错误分支。
		writeErr(w, http.StatusNotFound, "unknown or expired state（请重新发起添加账号）")
		return
	}
	sess.polling = true
	realm, userID := sess.realm, sess.userID
	p.loginMu.Unlock()

	res, status := p.pollLoginOnce(state, realm, userID)

	p.loginMu.Lock()
	if cur := p.logins[state]; cur != nil {
		cur.polling = false
		if status == http.StatusOK && res["done"] == true {
			cur.done = true
			cur.result = res
			cur.completedAt = time.Now()
		}
	}
	p.loginMu.Unlock()
	writeJSON(w, status, res)
}

// pollLoginOnce 真正打上游的一次轮询：取 token、查账号、落盘、热加载、签到。
// 不读写 p.loginMu（会话的并发控制由 loginPoll 负责），返回 (响应体, HTTP 状态)。
func (p *Panel) pollLoginOnce(state, realm, userID string) (map[string]any, int) {
	_, epToken, epAcct, origin := loginEndpoints(realm)

	// auth/token 是权威登录状态端点：pending 时业务 code 非 0（"login ing"）。
	tokRaw, _, err := doJSON(http.MethodGet, epToken+state, "", nil, origin)
	if err != nil {
		// pending / 未完成：调用方继续轮询。
		return map[string]any{"done": false, "message": err.Error()}, http.StatusOK
	}
	var tok struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
		ExpiresIn    int64  `json:"expiresIn"`
		Domain       string `json:"domain"`
	}
	if err := json.Unmarshal(tokRaw, &tok); err != nil || tok.AccessToken == "" {
		return map[string]any{"done": false, "message": "waiting for login"}, http.StatusOK
	}

	// 完成：取 uid/nickname（失败不阻塞，仅缺展示名）。
	var acct struct {
		UID          string `json:"uid"`
		EnterpriseID string `json:"enterpriseId"`
		Nickname     string `json:"nickname"`
	}
	if acctRaw, _, err := doJSON(http.MethodGet, epAcct+state, tok.AccessToken, nil, origin); err == nil {
		_ = json.Unmarshal(acctRaw, &acct)
	}
	if acct.UID == "" {
		return errBody("login done but no uid（token 已发但账号信息获取失败，请重试）"), http.StatusBadGateway
	}
	// UID 来自上游响应，未经校验就用于拼文件名会被路径穿越利用
	// （filepath.Join("./auths", "workbuddy-../../evil.json") → auths/evil.json）。
	// UID 是腾讯侧账号标识，实测为 UUID（十六进制与连字符），故只放行 [A-Za-z0-9_-]。
	if !validUID(acct.UID) {
		return errBody("上游返回的 uid 含非法字符，拒绝落盘（防路径穿越）"), http.StatusBadGateway
	}

	// 凭证落盘（嵌套形，与 auths/ 目录既有格式一致）→ 热加载进池。
	if err := os.MkdirAll(p.cfg.AuthDir, 0o755); err != nil {
		return errBody("mkdir auth dir: " + err.Error()), http.StatusInternalServerError
	}
	a := &auth.Auth{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second).Unix(),
		Domain:       tok.Domain,
		UID:          acct.UID,
		EnterpriseID: acct.EnterpriseID,
		Nickname:     acct.Nickname,
		FilePath:     filepath.Join(p.cfg.AuthDir, fmt.Sprintf("workbuddy-%s.json", acct.UID)),
	}
	// global 登录：落盘 auth.realm=global（Realm() 按此判域；不写则依赖 domain 后缀回落）。
	if realm == "global" {
		if _, err := auth.BackfillRealmFor(a, "global"); err != nil {
			return errBody("set realm: " + err.Error()), http.StatusInternalServerError
		}
	} else {
		// CN 也显式补 realm 键（幂等），让 auth 文件形态统一（与 LoadDir 存量迁移对齐）。
		_, _ = a.BackfillRealm()
	}
	if err := a.SaveAtomic(); err != nil {
		return errBody("save auth: " + err.Error()), http.StatusInternalServerError
	}
	p.cfg.Pool.Add(a)
	p.cfg.Pool.Revive(acct.UID) // 全新登录 = 人工恢复口径：清掉旧号遗留的禁用/冷却/熔断

	// 顺带签到 + 余额刷新（幂等；失败不影响登录结果，只体现在返回字段里）。
	// realm 分支：CN 走 DailyCheckin；global 无 CN 签到体系，改为注册激活 + trial 领取
	// （D4 门控同 scheduler：CN 任务端点对 global 不发起任何调用）。
	checkinMsg := ""
	remain := int64(-1)
	total := int64(0)
	if realm == "global" {
		// 注册激活（幂等）：region required 时自动补地区（白名单首个，HK）后重新激活。
		// 失败不阻断登录结果（auth 已落盘），只在返回字段里体现。
		if activated, err := p.cfg.Upstream.GlobalCompleteRegistration(a); err != nil {
			checkinMsg = "注册激活失败: " + err.Error()
			log.Printf("panel: global 注册激活 uid=%s: %v", acct.UID, err)
		} else if activated {
			log.Printf("panel: global 注册激活 uid=%s 完成", acct.UID)
		}
		// trial 加油包（幂等 14051 = 已领过，非错误）。
		if claimed, err := p.cfg.Upstream.ClaimTrial(a); err != nil {
			checkinMsg = joinMsg(checkinMsg, "trial 领取失败: "+err.Error())
			log.Printf("panel: global trial uid=%s: %v", acct.UID, err)
		} else if claimed {
			log.Printf("panel: global trial uid=%s 已领", acct.UID)
		}
	} else if !a.IsEnterprise() {
		// 企业版跳过签到：上游 POST /v2/billing/meter/daily-checkin 对企业号
		// 400 code 10001「企业账号不支持该操作」，发了只会把该错误写进登录返回。
		// 下方 UserResource 余额查询照常（企业额度走 get-enterprise-user-usage 口径）。
		if err := p.cfg.Upstream.DailyCheckin(a); err != nil {
			checkinMsg = err.Error()
		}
	}
	if rm, tt, err := p.cfg.Upstream.UserResource(a); err == nil {
		remain, total = rm, tt
		p.cfg.Pool.ReenableIfCredits(acct.UID, rm, tt)
	}

	// 注意：这里不再 delete(p.logins, state)。成功结果由 loginPoll 缓存
	// loginResultTTL，保证 5s 轮询的重试/并发请求拿到同一份 done 响应。
	log.Printf("panel: 新账号已热加载 uid=%s nickname=%q realm=%s user=%q（免重启生效）",
		acct.UID, acct.Nickname, realm, userID)
	// 企业切换会话预警：该形态下 /v2/report 行为事件被上游静默丢弃（200 不计分），
	// 成长任务全部无法点亮（签到/列表/额度/领养照常）。当场给出修复路径，
	// 避免用户事后对着「已上报但进度 0/x」排查（见 auth.IsEnterpriseSession）。
	if a.IsEnterpriseSession() && !a.IsEnterprise() {
		log.Printf("panel: WARN uid=%s 的凭证为企业切换会话（token_source=enterprise_switch）：成长任务行为事件会被上游静默丢弃；建议移除该账号，在浏览器退出企业切换（个人身份）后重新登录", acct.UID)
	}
	return map[string]any{
		"done":            true,
		"uid":             acct.UID,
		"nickname":        acct.Nickname,
		"realm":           realm,
		"user_id":         userID,
		"credits":         remain,
		"credits_total":   total,
		"checkin_message": checkinMsg,
	}, http.StatusOK
}

// errBody 构造与 writeErr 同形的错误响应体（供返回 (map, status) 的路径使用）。
func errBody(msg string) map[string]any {
	return map[string]any{"ok": false, "error": msg}
}

// joinMsg 拼接 login 完成后的提示消息（多段用「；」连接，空段跳过）。
func joinMsg(parts ...string) string {
	out := ""
	for _, s := range parts {
		if s == "" {
			continue
		}
		if out != "" {
			out += "；"
		}
		out += s
	}
	return out
}

// loginRegions 返回 global 注册可选地区（panel 前端选地区弹窗用；CN 不调用）。
// 未持账号时返回白名单静态兜底（前端只读展示，不依赖上游）。
func (p *Panel) loginRegions(w http.ResponseWriter, r *http.Request) {
	// 静态白名单（对齐国际版 web 展示集）：面板前端只读展示，无需账号态。
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"regions": []map[string]string{
			{"code": "HK", "name": "Hong Kong"},
			{"code": "MO", "name": "Macao"},
			{"code": "SG", "name": "Singapore"},
			{"code": "TH", "name": "Thailand"},
			{"code": "PH", "name": "Philippines"},
			{"code": "MY", "name": "Malaysia"},
			{"code": "ID", "name": "Indonesia"},
		},
	})
}
