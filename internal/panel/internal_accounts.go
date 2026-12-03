package panel

import (
	"log"
	"net/http"
)

// 内网账号接口（aistaff 用）：
//
//   GET    /internal/v1/accounts/{uid}  「这个 WorkBuddy 账号还在池里吗」
//   DELETE /internal/v1/accounts/{uid}  「把这个号从池里删掉」
//
// 与 /internal/v1/oauth/* 一样不鉴权（面板只监听内网）。开放删除是有意为之：
// aistaff 的「解绑」必须能让账号真正离开池，否则用户解绑后平台还在替他跑签到。
// 归属校验在 aistaff 侧（只有绑定了该 uid 的用户能解绑），面板这边只认 uid。
//
// 语义约定：
//   - 查不到账号不算错误，返回 200 + exists=false，调用方不用把 404 猜成「state 过期」；
//   - 删除幂等：账号已不在池里返回 200 + removed=false，不报 404。

// internalAccountStatus 查询账号是否存在并回带展示信息。
func (p *Panel) internalAccountStatus(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	if !validUID(uid) {
		writeErr(w, http.StatusBadRequest, "invalid uid")
		return
	}
	st, ok := p.cfg.Pool.AccountStatus(uid)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "exists": false, "uid": uid})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"exists":        true,
		"uid":           st.UID,
		"nickname":      st.Nickname,
		"realm":         st.Realm,
		"credits":       st.Credits,
		"credits_total": st.CreditsTotal,
	})
}

// internalAccountRemove 删除账号：出池 + 删 auth 文件，幂等。
func (p *Panel) internalAccountRemove(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	if !validUID(uid) {
		writeErr(w, http.StatusBadRequest, "invalid uid")
		return
	}
	a, fileMsg := p.removeAccountByUID(uid)
	if a == nil {
		log.Printf("panel: internal remove uid=%s（不在池中，按已删除处理）", uid)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": false})
		return
	}
	if fileMsg != "" {
		// 账号已出池（state 已落盘），文件残留只影响下次启动时被 LoadDir 扫回来，
		// 因此把错误回给调用方，但 removed 仍为 true。
		log.Printf("panel: internal remove uid=%s（auth 文件删除失败: %s）", uid, fileMsg)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"removed":    true,
			"file_error": fileMsg,
		})
		return
	}
	log.Printf("panel: internal remove uid=%s（已出池并删除凭证文件）", uid)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": true})
}
