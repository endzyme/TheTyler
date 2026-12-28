package handler

import (
	"net/http"

	"github.com/endzyme/the-tyler/web-app/internal/access"
	"github.com/endzyme/the-tyler/web-app/internal/session"
)

func (h *Handler) home(w http.ResponseWriter, r *http.Request) {
	emailAddr, _, err := session.Get(r, h.cfg.MagicLinkSecret)
	if err != nil {
		h.render(w, r, "home.html", nil)
		return
	}

	ip := extractIP(r, h.cfg.TrustProxy)
	if ip == "" {
		h.render(w, r, "home.html", nil)
		return
	}

	status, err := h.access.VisitFrom(r.Context(), emailAddr, ip)
	if err != nil {
		h.renderError(w, r, "Internal error.", 500)
		return
	}

	switch status {
	case access.IPUnknown:
		h.render(w, r, "home.html", map[string]any{
			"IP": ip,
		})
	case access.IPLive:
		h.render(w, r, "home.html", map[string]any{
			"IP":             ip,
			"AlreadyAllowed": true,
		})
	case access.IPExpired:
		h.render(w, r, "home.html", map[string]any{
			"IP":     ip,
			"Reauth": true,
		})
	}
}
