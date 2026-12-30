package ssl

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/sites"
	"github.com/jbkunama1/hAI.SERV/internal/tlsutil"
)

func fakeIssuer(t *testing.T, valid time.Duration, calls *[]string) func(context.Context, []string) ([]byte, []byte, time.Time, error) {
	return func(_ context.Context, names []string) ([]byte, []byte, time.Time, error) {
		*calls = append(*calls, strings.Join(names, ","))
		d := t.TempDir()
		if _, err := tlsutil.EnsureSelfSigned(d+"/c", d+"/k", names[0], -1); err != nil {
			return nil, nil, time.Time{}, err
		}
		c, _ := os.ReadFile(d + "/c")
		k, _ := os.ReadFile(d + "/k")
		return c, k, time.Now().Add(valid), nil
	}
}

func newService(t *testing.T) (*Service, *sites.Manager) {
	root := t.TempDir()
	for _, d := range []string{"/etc/php/8.4/fpm/pool.d", "/etc/nginx/sites-available", "/etc/nginx/sites-enabled", "/run/php"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.WriteFile(filepath.Join(root, "/run/php/php8.4-fpm.pid"), []byte("1"), 0o644)
	run := func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }
	m := &sites.Manager{Root: root, StatePath: "/var/lib/hserv/sites.json", Run: run}
	if err := config.WriteJSON(filepath.Join(root, "/etc/hserv/hserv.json"), config.Config{Hostname: "panel.example.de", AdminEmail: "a@example.de"}, 0o640); err != nil {
		t.Fatal(err)
	}
	return &Service{Root: root, ConfigPath: "/etc/hserv/hserv.json", Sites: m, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, m
}

func TestIssueSiteEnablesHTTPS(t *testing.T) {
	s, m := newService(t)
	var calls []string
	s.Issue = fakeIssuer(t, 90*24*time.Hour, &calls)
	ctx := context.Background()
	if _, err := m.CreateDomain(ctx, "example.de", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueSite(ctx, "example.de"); err != nil {
		t.Fatal(err)
	}
	if calls[0] != "example.de,www.example.de" {
		t.Fatalf("Namen: %v", calls)
	}
	vh, _ := os.ReadFile(m.Root + "/etc/nginx/sites-available/hserv-example.de.conf")
	for _, want := range []string{"listen 443 ssl;", "return 301 https://$host$request_uri;", "/etc/hserv/ssl/example.de/fullchain.pem", "acme-challenge", "Strict-Transport-Security"} {
		if !strings.Contains(string(vh), want) {
			t.Errorf("vhost ohne %q", want)
		}
	}
	fi, _ := os.Stat(m.Root + "/etc/hserv/ssl/example.de/privkey.pem")
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("Schlüsselrechte %v", fi.Mode().Perm())
	}
	site, _ := m.Get("example.de")
	if !site.SSL || site.CertEnd.IsZero() {
		t.Fatalf("%+v", site)
	}
}

func TestIssueFailureKeepsHTTP(t *testing.T) {
	s, m := newService(t)
	s.Issue = func(context.Context, []string) ([]byte, []byte, time.Time, error) {
		return nil, nil, time.Time{}, errors.New("ACME kaputt")
	}
	ctx := context.Background()
	m.CreateDomain(ctx, "example.de", false)
	if _, err := s.IssueSite(ctx, "example.de"); err == nil {
		t.Fatal("Fehler verschluckt")
	}
	vh, _ := os.ReadFile(m.Root + "/etc/nginx/sites-available/hserv-example.de.conf")
	if strings.Contains(string(vh), "443") {
		t.Fatal("HTTPS ohne Zertifikat eingeschaltet")
	}
}

func TestRenewDue(t *testing.T) {
	s, m := newService(t)
	var calls []string
	s.Issue = fakeIssuer(t, 10*24*time.Hour, &calls) // läuft bald ab
	ctx := context.Background()
	m.CreateDomain(ctx, "bald.de", false)
	m.CreateDomain(ctx, "lange.de", false)
	s.IssueSite(ctx, "bald.de")
	s.Issue = fakeIssuer(t, 80*24*time.Hour, &calls)
	s.IssueSite(ctx, "lange.de")
	calls = nil
	r := s.RenewDue(ctx, time.Now(), -1)
	if len(r) != 1 || r[0] != "bald.de" || len(calls) != 1 {
		t.Fatalf("verlängert: %v, Aufrufe %v", r, calls)
	}
}

func TestIssuePanel(t *testing.T) {
	s, _ := newService(t)
	var calls []string
	s.Issue = fakeIssuer(t, 90*24*time.Hour, &calls)
	reloaded := false
	s.Reload = func(context.Context) error { reloaded = true; return nil }
	if _, err := s.IssuePanel(context.Background(), -1); err != nil {
		t.Fatal(err)
	}
	if calls[0] != "panel.example.de" || !reloaded {
		t.Fatal(calls, reloaded)
	}
	if _, err := NotAfter(s.p(PanelCert)); err != nil {
		t.Fatal(err)
	}
	snip, _ := os.ReadFile(s.p(panelSnippet))
	if !strings.Contains(string(snip), "server_name panel.example.de;") {
		t.Fatal(string(snip))
	}
}
