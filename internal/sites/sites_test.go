package sites

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fake struct {
	calls  []string
	failOn string
}

func (f *fake) run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	if f.failOn != "" && strings.HasPrefix(c, f.failOn) {
		return []byte("simulierter Fehler"), errors.New("exit 1")
	}
	return nil, nil
}

func (f *fake) has(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func newManager(t *testing.T) (*Manager, *fake) {
	root := t.TempDir()
	for _, d := range []string{"/etc/php/8.2/fpm/pool.d", "/etc/php/8.4/fpm/pool.d", "/etc/nginx/sites-available", "/etc/nginx/sites-enabled", "/run/php"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(root, "/run/php/php8.4-fpm.pid"), []byte("4242\n"), 0o644)
	f := &fake{}
	return &Manager{Root: root, StatePath: "/var/lib/hserv/sites.json", Run: f.run}, f
}

func exists(m *Manager, p string) bool { _, err := os.Lstat(m.p(p)); return err == nil }

func TestUserName(t *testing.T) {
	u := UserName("ein-sehr-langer-domainname-der-nicht-passt.example.de")
	if len(u) > 32 || !strings.HasPrefix(u, "w_") {
		t.Fatalf("%q (%d)", u, len(u))
	}
	if UserName("a.de") == UserName("a-de.de") {
		t.Fatal("Namen nicht eindeutig")
	}
}

func TestCreateAndDeleteDomain(t *testing.T) {
	m, f := newManager(t)
	ctx := context.Background()
	s, err := m.CreateDomain(ctx, "example.de", true)
	if err != nil {
		t.Fatal(err)
	}
	if s.PHP != "8.4" || s.DocRoot != "/var/www/example.de/htdocs" {
		t.Fatalf("%+v", s)
	}
	vhost, _ := os.ReadFile(m.p(vhostPath("example.de")))
	for _, want := range []string{"server_name example.de www.example.de;", "fastcgi_pass unix:/run/php/hserv-example.de.sock;", "root /var/www/example.de/htdocs;"} {
		if !strings.Contains(string(vhost), want) {
			t.Errorf("vhost ohne %q", want)
		}
	}
	pool, _ := os.ReadFile(m.p(poolPath("8.4", "example.de")))
	if !strings.Contains(string(pool), "user = "+s.User) || !strings.Contains(string(pool), "open_basedir] = /var/www/example.de/") {
		t.Fatalf("Pool:\n%s", pool)
	}
	if !exists(m, enabledPath("example.de")) || !f.has("useradd") || !f.has("nginx -t") || !f.has("kill -USR2 4242") || !f.has("nginx -s reload") {
		t.Fatalf("Aufrufe: %q", f.calls)
	}
	if _, err := m.CreateDomain(ctx, "example.de", false); err != ErrExists {
		t.Fatal("doppelt angelegt:", err)
	}
	if _, err := m.CreateDomain(ctx, "shop.example.de", false); err == nil {
		t.Fatal("Subdomain als Domain angelegt")
	}

	sub, err := m.CreateSubdomain(ctx, "blog.example.de", "example.de")
	if err != nil {
		t.Fatal(err)
	}
	if sub.User != s.User || sub.DocRoot != "/var/www/example.de/subdomains/blog/htdocs" {
		t.Fatalf("%+v", sub)
	}
	sv, _ := os.ReadFile(m.p(vhostPath("blog.example.de")))
	if !strings.Contains(string(sv), "fastcgi_pass unix:/run/php/hserv-example.de.sock;") {
		t.Fatal("Subdomain nutzt nicht den Pool der Domain")
	}
	if _, err := m.CreateSubdomain(ctx, "blog.andere.de", "example.de"); err != ErrBadParent {
		t.Fatal(err)
	}

	l, _ := m.List()
	if len(l) != 2 || l[0].Name != "example.de" || l[1].Name != "blog.example.de" {
		t.Fatalf("Liste %+v", l)
	}
	if _, err := m.Delete(ctx, "example.de", false); err != ErrHasChildren {
		t.Fatal("Domain mit Subdomain gelöscht:", err)
	}
	removed, err := m.Delete(ctx, "example.de", true)
	if err != nil || len(removed) != 2 {
		t.Fatal(removed, err)
	}
	for _, p := range []string{vhostPath("example.de"), vhostPath("blog.example.de"), enabledPath("example.de"), poolPath("8.4", "example.de"), "/var/www/example.de"} {
		if exists(m, p) {
			t.Errorf("%s nicht gelöscht", p)
		}
	}
	if !f.has("tar -czf /var/lib/hserv/trash/example.de-") || !f.has("userdel "+s.User) {
		t.Fatalf("Sicherung/userdel fehlt: %q", f.calls)
	}
	if l, _ := m.List(); len(l) != 0 {
		t.Fatalf("Zustand nicht leer: %+v", l)
	}
}

func TestRollbackOnNginxError(t *testing.T) {
	m, f := newManager(t)
	f.failOn = "nginx -t"
	if _, err := m.CreateDomain(context.Background(), "kaputt.de", false); err == nil {
		t.Fatal("Fehler nicht gemeldet")
	}
	for _, p := range []string{vhostPath("kaputt.de"), enabledPath("kaputt.de"), poolPath("8.4", "kaputt.de"), "/var/www/kaputt.de"} {
		if exists(m, p) {
			t.Errorf("%s nach Rücknahme noch da", p)
		}
	}
	if !f.has("userdel " + UserName("kaputt.de")) {
		t.Fatal("Benutzer nicht entfernt")
	}
	if l, _ := m.List(); len(l) != 0 {
		t.Fatal("Zustand enthält kaputte Domain")
	}
}

func TestRejectsBadNames(t *testing.T) {
	m, _ := newManager(t)
	for _, n := range []string{"../../etc", "a.de;reboot", "EXAMPLE.de", "localhost"} {
		if _, err := m.CreateDomain(context.Background(), n, false); err == nil {
			t.Errorf("%q angenommen", n)
		}
	}
}

func TestNoWebserver(t *testing.T) {
	m := &Manager{Root: t.TempDir(), StatePath: "/s.json", Run: (&fake{}).run}
	if _, err := m.CreateDomain(context.Background(), "example.de", false); err != ErrNoWebserver {
		t.Fatal(err)
	}
}
