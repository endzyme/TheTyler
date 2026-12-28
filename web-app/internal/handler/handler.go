package handler

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/endzyme/the-tyler/web-app/internal/access"
	"github.com/endzyme/the-tyler/web-app/internal/config"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	"github.com/endzyme/the-tyler/web-app/internal/email"
	"github.com/endzyme/the-tyler/web-app/internal/session"
)

//go:embed templates
var templatesFS embed.FS

//go:embed static/favicon.svg
var faviconSVG []byte

// store is the part of the database that handlers may use directly. It leaves out
// everything that changes access, which must go through access.Service so that
// sync clients are signaled.
type store interface {
	ListAuthorizedEmails(ctx context.Context) ([]db.AuthorizedEmail, error)
	ListIPRecords(ctx context.Context) ([]db.IPRecord, error)
	ListAPIKeys(ctx context.Context) ([]db.APIKey, error)
	ListAPIKeyCIDRsByKeyID(ctx context.Context) (map[int64][]string, error)
	IsTokenUsed(ctx context.Context, tokenHash string) (bool, error)
	MarkTokenUsed(ctx context.Context, tokenHash string) error
	DeleteExpiredTokens(ctx context.Context, olderThan time.Duration) error
}

type Handler struct {
	cfg           *config.Config
	access        *access.Service
	store         store
	mailer        email.Mailer
	version       string
	tmplMu        sync.RWMutex
	tmplCache     map[string]*template.Template
	fsys          fs.FS
	submitLimiter *rateLimiter
}

func New(cfg *config.Config, accessSvc *access.Service, database *db.DB, mailer email.Mailer, version string) (*Handler, error) {
	h := &Handler{
		cfg:           cfg,
		access:        accessSvc,
		store:         database,
		mailer:        mailer,
		version:       version,
		tmplCache:     make(map[string]*template.Template),
		submitLimiter: newRateLimiter(5, 5*time.Minute),
	}

	if err := h.initFS(); err != nil {
		return nil, err
	}

	if !cfg.Dev {
		for _, name := range []string{"home.html", "authorized.html", "error.html", "admin.html"} {
			if _, err := h.tmplFor(name); err != nil {
				return nil, err
			}
		}
	}

	return h, nil
}

func (h *Handler) initFS() error {
	if h.cfg.Dev {
		h.fsys = os.DirFS("internal/handler/templates")
	} else {
		sub, err := fs.Sub(templatesFS, "templates")
		if err != nil {
			return err
		}
		h.fsys = sub
	}
	return nil
}

func (h *Handler) tmplFor(page string) (*template.Template, error) {
	if !h.cfg.Dev {
		h.tmplMu.RLock()
		t, ok := h.tmplCache[page]
		h.tmplMu.RUnlock()
		if ok {
			return t, nil
		}
	}

	if h.cfg.Dev {
		if err := h.initFS(); err != nil {
			return nil, err
		}
	}

	t, err := template.ParseFS(h.fsys, "base.html", page)
	if err != nil {
		return nil, err
	}

	if !h.cfg.Dev {
		h.tmplMu.Lock()
		h.tmplCache[page] = t
		h.tmplMu.Unlock()
	}

	return t, nil
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /favicon.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(faviconSVG)
	})
	mux.HandleFunc("GET /{$}", h.home)
	// These URLs stay in the address bar after a form post, so reloading or
	// bookmarking them must still lead somewhere.
	mux.Handle("GET /submit", http.RedirectHandler("/", http.StatusSeeOther))
	mux.Handle("GET /authorize", http.RedirectHandler("/", http.StatusSeeOther))
	mux.HandleFunc("POST /submit", h.submit)
	mux.HandleFunc("GET /verify", h.verify)
	mux.HandleFunc("POST /authorize", h.requireCSRF(h.authorize))
	mux.HandleFunc("POST /logout", h.logout)
	mux.HandleFunc("GET /admin", h.requireAdmin(h.admin))
	mux.HandleFunc("POST /admin/emails", h.requireAdmin(h.requireCSRF(h.adminEmails)))
	mux.HandleFunc("POST /admin/ips", h.requireAdmin(h.requireCSRF(h.adminIPs)))
	mux.HandleFunc("POST /admin/keys", h.requireAdmin(h.requireCSRF(h.adminKeys)))
	mux.HandleFunc("POST /admin/keys/cidrs", h.requireAdmin(h.requireCSRF(h.adminKeyCIDRs)))
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	session.Clear(w, h.cfg.SecureCookie)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) csrfToken(r *http.Request) string {
	c, err := r.Cookie(session.CookieName)
	if err != nil || c.Value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, h.cfg.MagicLinkSecret)
	mac.Write([]byte("csrf:" + c.Value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h *Handler) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			h.renderError(w, r, "Bad request.", http.StatusBadRequest)
			return
		}
		submitted := r.FormValue("csrf_token")
		expected := h.csrfToken(r)
		if expected == "" || subtle.ConstantTimeCompare([]byte(submitted), []byte(expected)) != 1 {
			h.renderError(w, r, "Invalid or missing CSRF token.", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (h *Handler) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	if emailAddr, isAdmin, err := session.Get(r, h.cfg.MagicLinkSecret); err == nil {
		data["LoggedIn"] = true
		data["SessionEmail"] = emailAddr
		data["SessionIsAdmin"] = isAdmin
	}
	data["CSRFToken"] = h.csrfToken(r)

	t, err := h.tmplFor(page)
	if err != nil {
		log.Printf("template load %s: %v", page, err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "base", data); err != nil {
		log.Printf("template execute %s: %v", page, err)
	}
}

func (h *Handler) renderFragment(w http.ResponseWriter, page, name string, data any) {
	t, err := h.tmplFor(page)
	if err != nil {
		log.Printf("template load %s: %v", page, err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("template fragment %s/%s: %v", page, name, err)
	}
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, msg string, code int) {
	log.Printf("http error: status=%d method=%s path=%q remote=%s msg=%q", code, r.Method, r.URL.Path, r.RemoteAddr, msg)
	// Set the content type before writing the status line; headers set after
	// WriteHeader are ignored, which (combined with nosniff) would otherwise
	// leave error pages without a declared HTML content type.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	h.render(w, r, "error.html", map[string]any{"Error": msg})
}

func (h *Handler) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		emailAddr, _, err := session.Get(r, h.cfg.MagicLinkSecret)
		if err != nil {
			log.Printf("admin auth: missing/invalid session: method=%s path=%s remote=%s", r.Method, r.URL.Path, r.RemoteAddr)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if !slices.Contains(h.cfg.AdminEmails, emailAddr) {
			log.Printf("admin auth: forbidden email=%q method=%s path=%s remote=%s", emailAddr, r.Method, r.URL.Path, r.RemoteAddr)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}
