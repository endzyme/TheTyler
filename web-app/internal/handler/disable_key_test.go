package handler

import (
	"errors"
	"io"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/endzyme/the-tyler/web-app/internal/config"
	"github.com/endzyme/the-tyler/web-app/internal/db"
	"github.com/endzyme/the-tyler/web-app/internal/grpctest"
)

func TestDisableKeyRemovesItsCIDRsBeforeDisconnecting(t *testing.T) {
	database, err := db.Open("file:"+filepath.Join(t.TempDir(), "app.db"), 90)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	id := grpctest.CreateKey(t, database, "key")
	if err := database.AddAPIKeyCIDR(t.Context(), id, "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}

	accessSvc, stream, first := grpctest.Subscribe(t, database, "key")
	if len(first.GetCidrs()) != 1 {
		t.Fatalf("initial CIDRs = %v, want one", first.GetCidrs())
	}

	h, err := New(&config.Config{}, accessSvc, database, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"action": {"disable"}, "id": {strconv.FormatInt(id, 10)}}
	req := httptest.NewRequest("POST", "/admin/keys", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.adminKeys(httptest.NewRecorder(), req)

	next, err := stream.Recv()
	if err != nil {
		t.Fatalf("disconnected without a final snapshot: %v", err)
	}
	if len(next.GetCidrs()) != 0 {
		t.Fatalf("disabled key's CIDRs still pushed: %v", next.GetCidrs())
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("stream not closed after disable: %v", err)
	}
}
