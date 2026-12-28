package handler

import (
	"errors"
	"net/http"

	"github.com/endzyme/the-tyler/web-app/internal/access"
	"github.com/endzyme/the-tyler/web-app/internal/session"
)

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	emailAddr, _, err := session.Get(r, h.cfg.MagicLinkSecret)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	ip := extractIP(r, h.cfg.TrustProxy)
	if ip == "" {
		h.renderError(w, r, "Could not determine your IP address.", http.StatusBadRequest)
		return
	}

	existed, err := h.access.AuthorizeIP(r.Context(), emailAddr, ip)
	if errors.Is(err, access.ErrNotAuthorized) {
		h.renderError(w, r, "Your access has been revoked. Please contact your administrator.", http.StatusForbidden)
		return
	}
	if err != nil {
		h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
		return
	}

	h.render(w, r, "authorized.html", map[string]any{
		"IP":     ip,
		"Reauth": existed,
	})
}
