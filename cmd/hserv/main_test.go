package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
)

func TestHealthzWithAgent(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "a.sock")
	s := agent.New(sock, "inst-1", []uint32{uint32(os.Getuid())}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	l, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx, l)

	rec := httptest.NewRecorder()
	Handler(sock).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("Status %d", rec.Code)
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["agent"] != "ok" || out["instance_id"] != "inst-1" {
		t.Fatalf("Antwort: %v", out)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("Sicherheits-Header fehlt")
	}
}

func TestHealthzWithoutAgent(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler(filepath.Join(t.TempDir(), "fehlt.sock")).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("Status %d, erwartet 503", rec.Code)
	}
}
