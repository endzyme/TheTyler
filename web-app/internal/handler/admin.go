package handler

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/mail"
	"strconv"
	"strings"

	"github.com/endzyme/the-tyler/web-app/internal/access"
)

func isIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func (h *Handler) admin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	emails, err := h.store.ListAuthorizedEmails(ctx)
	if err != nil {
		h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
		return
	}
	ips, err := h.store.ListIPRecords(ctx)
	if err != nil {
		h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
		return
	}
	keys, err := h.store.ListAPIKeys(ctx)
	if err != nil {
		h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
		return
	}
	keyCIDRs, err := h.store.ListAPIKeyCIDRsByKeyID(ctx)
	if err != nil {
		h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
		return
	}
	keyClients := h.access.ConnectedClients()

	h.render(w, r, "admin.html", map[string]any{
		"Emails":         emails,
		"IPs":            ips,
		"Keys":           keys,
		"KeyConnections": connectionCounts(keyClients),
		"KeyClients":     keyClients,
		"KeyCIDRs":       keyCIDRs,
		"AppVersion":     h.version,
	})
}

func connectionCounts(clients map[string][]access.ClientConn) map[string]int {
	counts := make(map[string]int, len(clients))
	for keyHash, conns := range clients {
		counts[keyHash] = len(conns)
	}
	return counts
}

func (h *Handler) keysPartialData(ctx context.Context, r *http.Request) (map[string]any, error) {
	keys, err := h.store.ListAPIKeys(ctx)
	if err != nil {
		return nil, err
	}
	keyCIDRs, err := h.store.ListAPIKeyCIDRsByKeyID(ctx)
	if err != nil {
		return nil, err
	}
	keyClients := h.access.ConnectedClients()
	return map[string]any{
		"Keys":           keys,
		"KeyConnections": connectionCounts(keyClients),
		"KeyClients":     keyClients,
		"KeyCIDRs":       keyCIDRs,
		"CSRFToken":      h.csrfToken(r),
		"AppVersion":     h.version,
	}, nil
}

func (h *Handler) adminEmails(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, "Bad request.", http.StatusBadRequest)
		return
	}

	action := r.FormValue("action")
	emailAddr := strings.TrimSpace(r.FormValue("email"))

	ctx := r.Context()

	switch action {
	case "add":
		if emailAddr == "" {
			h.renderError(w, r, "Email required.", http.StatusBadRequest)
			return
		}
		if len(emailAddr) > maxEmailLen {
			h.renderError(w, r, "Email address too long.", http.StatusBadRequest)
			return
		}
		parsed, err := mail.ParseAddress(emailAddr)
		if err != nil {
			h.renderError(w, r, "Invalid email address.", http.StatusBadRequest)
			return
		}
		if err := h.access.AddEmail(ctx, parsed.Address); err != nil {
			log.Printf("admin: add email: %v", err)
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}
	case "remove":
		if emailAddr == "" {
			h.renderError(w, r, "Email required.", http.StatusBadRequest)
			return
		}
		if err := h.access.RemoveEmail(ctx, emailAddr); err != nil {
			log.Printf("admin: remove email: %v", err)
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}
	default:
		h.renderError(w, r, "Unknown action.", http.StatusBadRequest)
		return
	}

	if r.Header.Get("HX-Request") == "true" {
		emails, err := h.store.ListAuthorizedEmails(ctx)
		if err != nil {
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}
		h.renderFragment(w, "admin.html", "emails-partial", map[string]any{
			"Emails":    emails,
			"CSRFToken": h.csrfToken(r),
		})
		return
	}

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h *Handler) adminIPs(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, "Bad request.", http.StatusBadRequest)
		return
	}

	action := r.FormValue("action")
	ipAddr := strings.TrimSpace(r.FormValue("ip"))
	emailAddr := strings.TrimSpace(r.FormValue("email"))
	ctx := r.Context()

	switch action {
	case "remove":
		if ipAddr == "" || emailAddr == "" {
			h.renderError(w, r, "Email and IP required.", http.StatusBadRequest)
			return
		}
		if !isIPOrCIDR(ipAddr) {
			h.renderError(w, r, "Invalid IP address.", http.StatusBadRequest)
			return
		}
		if err := h.access.RemoveIP(ctx, emailAddr, ipAddr); err != nil {
			log.Printf("admin: remove ip %q for %q: %v", ipAddr, emailAddr, err)
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}
	default:
		h.renderError(w, r, "Unknown action.", http.StatusBadRequest)
		return
	}

	if r.Header.Get("HX-Request") == "true" {
		ips, err := h.store.ListIPRecords(ctx)
		if err != nil {
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}
		h.renderFragment(w, "admin.html", "ips-partial", map[string]any{
			"IPs":       ips,
			"CSRFToken": h.csrfToken(r),
		})
		return
	}

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h *Handler) adminKeys(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, "Bad request.", http.StatusBadRequest)
		return
	}

	action := r.FormValue("action")
	ctx := r.Context()

	switch action {
	case "create":
		name := strings.TrimSpace(r.FormValue("name"))
		if name == "" {
			h.renderError(w, r, "Key name required.", http.StatusBadRequest)
			return
		}

		id, key, err := h.access.CreateKey(ctx, name)
		if err != nil {
			log.Printf("admin: create key: %v", err)
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}

		data, err := h.keysPartialData(ctx, r)
		if err != nil {
			log.Printf("admin: list keys after create: %v", err)
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}
		data["NewKey"] = key
		data["NewKeyID"] = id
		data["NewKeyName"] = name

		if r.Header.Get("HX-Request") == "true" {
			h.renderFragment(w, "admin.html", "keys-partial", data)
			return
		}

		emails, _ := h.store.ListAuthorizedEmails(ctx)
		ips, _ := h.store.ListIPRecords(ctx)
		data["Emails"] = emails
		data["IPs"] = ips
		h.render(w, r, "admin.html", data)

	case "disable":
		idStr := r.FormValue("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			h.renderError(w, r, "Invalid key ID.", http.StatusBadRequest)
			return
		}
		if err := h.access.DisableKey(ctx, id); err != nil {
			log.Printf("admin: disable key %d: %v", id, err)
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}

		h.renderKeysPartialOrRedirect(w, r, ctx)

	case "enable":
		idStr := r.FormValue("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			h.renderError(w, r, "Invalid key ID.", http.StatusBadRequest)
			return
		}
		if err := h.access.EnableKey(ctx, id); err != nil {
			log.Printf("admin: enable key %d: %v", id, err)
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}

		h.renderKeysPartialOrRedirect(w, r, ctx)

	case "delete":
		idStr := r.FormValue("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			h.renderError(w, r, "Invalid key ID.", http.StatusBadRequest)
			return
		}
		if err := h.access.DeleteDisabledKey(ctx, id); err != nil {
			log.Printf("admin: delete key %d: %v", id, err)
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}

		h.renderKeysPartialOrRedirect(w, r, ctx)

	default:
		h.renderError(w, r, "Unknown action.", http.StatusBadRequest)
	}
}

func (h *Handler) renderKeysPartialOrRedirect(w http.ResponseWriter, r *http.Request, ctx context.Context) {
	if r.Header.Get("HX-Request") == "true" {
		data, err := h.keysPartialData(ctx, r)
		if err != nil {
			h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
			return
		}
		h.renderFragment(w, "admin.html", "keys-partial", data)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h *Handler) adminKeyCIDRs(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, "Bad request.", http.StatusBadRequest)
		return
	}

	action := r.FormValue("action")
	idStr := r.FormValue("key_id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		h.renderError(w, r, "Invalid key ID.", http.StatusBadRequest)
		return
	}
	cidr := r.FormValue("cidr")
	ctx := r.Context()

	switch action {
	case "add":
		err = h.access.AddKeyNetwork(ctx, id, cidr)
	case "remove":
		err = h.access.RemoveKeyNetwork(ctx, id, cidr)
	default:
		h.renderError(w, r, "Unknown action.", http.StatusBadRequest)
		return
	}
	switch {
	case errors.Is(err, access.ErrInvalidNetwork):
		h.renderError(w, r, "Invalid IP address or CIDR.", http.StatusBadRequest)
		return
	case errors.Is(err, access.ErrUnknownKey):
		h.renderError(w, r, "Unknown API key.", http.StatusBadRequest)
		return
	case err != nil:
		log.Printf("admin: %s cidr %q on key %d: %v", action, cidr, id, err)
		h.renderError(w, r, "Internal error.", http.StatusInternalServerError)
		return
	}

	h.renderKeysPartialOrRedirect(w, r, ctx)
}
