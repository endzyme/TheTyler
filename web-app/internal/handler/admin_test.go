package handler

import (
	"bytes"
	"html/template"
	"strings"
	"testing"
	"time"

	"github.com/endzyme/the-tyler/web-app/internal/access"
	"github.com/endzyme/the-tyler/web-app/internal/db"
)

func TestKeysPartialRendersCIDRs(t *testing.T) {
	tmpl, err := template.ParseFS(templatesFS, "templates/base.html", "templates/admin.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	data := map[string]any{
		"Keys": []db.APIKey{
			{ID: 7, Name: "server-1", KeyHash: "hash7", CreatedAt: time.Now()},
		},
		"KeyConnections": map[string]int{"hash7": 1},
		"KeyCIDRs":       map[int64][]string{7: {"203.0.113.0/24"}},
		"CSRFToken":      "tok",
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "keys-partial", data); err != nil {
		t.Fatalf("execute keys-partial: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"203.0.113.0/24",
		`name="key_id" value="7"`,
		`/admin/keys/cidrs`,
		`name="action" value="add"`,
		`name="action" value="remove"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("keys-partial output missing %q\n---\n%s", want, out)
		}
	}
}

func TestKeysPartialRendersConnectedClients(t *testing.T) {
	tmpl, err := template.ParseFS(templatesFS, "templates/base.html", "templates/admin.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	connectedAt := time.Date(2026, 8, 4, 9, 30, 0, 0, time.UTC)
	data := map[string]any{
		"Keys": []db.APIKey{
			{ID: 7, Name: "server-1", KeyHash: "hash7", CreatedAt: time.Now()},
		},
		"KeyConnections": map[string]int{"hash7": 2},
		"KeyClients": map[string][]access.ClientConn{
			"hash7": {
				{IP: "203.0.113.5", Version: "v1.4.0", ConnectedAt: connectedAt},
				{IP: "198.51.100.9", Version: "v1.3.0", ConnectedAt: connectedAt},
			},
		},
		"KeyCIDRs":   map[int64][]string{},
		"AppVersion": "v1.4.0",
		"CSRFToken":  "tok",
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "keys-partial", data); err != nil {
		t.Fatalf("execute keys-partial: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"Connected clients",
		"203.0.113.5",
		"198.51.100.9",
		"v1.3.0",
		"2026-08-04 09:30 UTC",
		"drift",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("keys-partial output missing %q\n---\n%s", want, out)
		}
	}

	if n := strings.Count(out, "drift"); n != 1 {
		t.Errorf("expected exactly one drift marker, got %d\n---\n%s", n, out)
	}
}

// A sync client built before version reporting sends no client_version, so the
// server records an empty string.
func TestKeysPartialHandlesPreVersionClient(t *testing.T) {
	tmpl, err := template.ParseFS(templatesFS, "templates/base.html", "templates/admin.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}

	data := map[string]any{
		"Keys": []db.APIKey{
			{ID: 7, Name: "server-1", KeyHash: "hash7", CreatedAt: time.Now()},
		},
		"KeyConnections": map[string]int{"hash7": 1},
		"KeyClients": map[string][]access.ClientConn{
			"hash7": {
				{IP: "203.0.113.5", Version: "", ConnectedAt: time.Date(2026, 8, 4, 9, 30, 0, 0, time.UTC)},
			},
		},
		"KeyCIDRs":   map[int64][]string{},
		"AppVersion": "v1.4.0",
		"CSRFToken":  "tok",
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "keys-partial", data); err != nil {
		t.Fatalf("execute keys-partial: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "203.0.113.5") {
		t.Errorf("pre-version client connection not rendered\n---\n%s", out)
	}
	if !strings.Contains(out, "unknown") {
		t.Errorf("pre-version client should render as 'unknown'\n---\n%s", out)
	}
	if strings.Contains(out, "drift") {
		t.Errorf("pre-version client (empty version) must not be flagged as drift\n---\n%s", out)
	}
}
