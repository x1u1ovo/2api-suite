package server

import (
	_ "embed"
	"net/http"
	"strconv"
	"strings"
)

//go:embed panel.html
var panelHTMLRaw string

func (h *Handler) servePanel(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/admin" && r.URL.Path != "/admin/" && r.URL.Path != "/panel" && r.URL.Path != "/panel/" {
		http.NotFound(w, r)
		return
	}
	html := panelHTMLRaw
	html = strings.ReplaceAll(html, "__SERVICE_NAME__", "codearts2api")
	html = strings.ReplaceAll(html, "__SERVICE_TITLE__", "CodeArts2API")
	html = strings.ReplaceAll(html, "__LOGO__", "CA")
	html = strings.ReplaceAll(html, "__ACCENT__", "#0284c7")
	// 把服务端 api_key 注入到面板，页面加载时自动写入 localStorage，免手动输入。
	html = strings.ReplaceAll(html, "__AUTO_KEY__", strconv.Quote(h.cfg.APIKey))
	// 注：CodeArts 账号本身有签到积分（/admin/api/checkin 会返回本次领取的 credits），
	// 因此不再把「积分 / 签到」改写为其他文案，面板如实展示积分与签到状态。
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(html))
}
