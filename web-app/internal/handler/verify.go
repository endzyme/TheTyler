package handler

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/endzyme/the-tyler/web-app/internal/db"
	"github.com/endzyme/the-tyler/web-app/internal/session"
	"github.com/endzyme/the-tyler/web-app/internal/token"
)

func (h *Handler) verify(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("token")
	if raw == "" {
		h.renderError(w, r, "Missing token.", http.StatusBadRequest)
		return
	}

	tok, err := token.Parse(h.cfg.MagicLinkSecret, raw)
	if err != nil {
		if errors.Is(err, token.ErrExpired) {
			h.renderError(w, r, "This link has expired. Please request a new one.", http.StatusGone)
			return
		}
		h.renderError(w, r, "Invalid or tampered link.", http.StatusBadRequest)
		return
	}

	hash := tokenHash(raw)
	used, err := h.store.IsTokenUsed(r.Context(), hash)
	if err != nil {
		h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
		return
	}
	if used {
		// If they already have a valid session (clicked the link twice), just send them home
		if _, _, err := session.Get(r, h.cfg.MagicLinkSecret); err == nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		h.renderError(w, r, "This link has already been used.", http.StatusGone)
		return
	}

	if err := h.store.MarkTokenUsed(r.Context(), hash); err != nil {
		if errors.Is(err, db.ErrTokenAlreadyUsed) {
			if _, _, err := session.Get(r, h.cfg.MagicLinkSecret); err == nil {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			h.renderError(w, r, "This link has already been used.", http.StatusGone)
			return
		}
		h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
		return
	}

	isAdmin := slices.Contains(h.cfg.AdminEmails, tok.Email)
	session.Set(w, h.cfg.MagicLinkSecret, tok.Email, isAdmin, h.cfg.SecureCookie)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func tokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", sum)
}

const tokenCleanupInterval = time.Hour

// RunTokenCleanup deletes records of used links that have since expired, every
// hour until ctx is done.
func (h *Handler) RunTokenCleanup(ctx context.Context) {
	ticker := time.NewTicker(tokenCleanupInterval)
	defer ticker.Stop()

	for {
		h.deleteExpiredTokens(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (h *Handler) deleteExpiredTokens(ctx context.Context) {
	// A record must outlive its token, or the link could be used again. The 24h
	// minimum covers links sent before an operator shortened TokenExpiry.
	if err := h.store.DeleteExpiredTokens(ctx, max(24*time.Hour, h.cfg.TokenExpiry)); err != nil {
		log.Printf("token cleanup: %v", err)
	}
}
