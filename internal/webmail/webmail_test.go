package webmail

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jbkunama1/hAI.SERV/internal/sites"
)

func tgz(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for n, c := range files {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	return b.Bytes()
}

func newM(t *testing.T, pkg []byte, components string) (*Manager, *[]string) {
	root := t.TempDir()
	var calls []string
	run := func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	for _, d := range []string{"/etc/php/8.2/fpm/pool.d", "/etc/nginx/sites-available", "/etc/nginx/sites-enabled", "/etc/hserv"} {
		os.MkdirAll(root+d, 0o755)
	}
	os.MkdirAll(root+"/run/php", 0o755)
	os.WriteFile(root+"/run/php/php8.2-fpm.pid", []byte("4242\n"), 0o644)
	os.MkdirAll(root+"/etc/hserv/mail", 0o700)
	os.WriteFile(root+"/etc/hserv/mail/tls.crt", []byte("x"), 0o644)
	os.WriteFile(root+"/etc/hserv/hserv.json", []byte(`{"hostname":"server.example.de","components":[`+components+`]}`), 0o600)
	sum := sha256.Sum256(pkg)
	m := &Manager{Root: root, ConfigPath: "/etc/hserv/hserv.json", Run: run,
		Sites:  &sites.Manager{Root: root, StatePath: "/var/lib/hserv/sites.json", Run: run},
		Fetch:  func(context.Context) ([]byte, error) { return pkg, nil },
		SHA256: hex.EncodeToString(sum[:])}
	return m, &calls
}

func TestInstall(t *testing.T) {
	pkg := tgz(t, map[string]string{"index.php": "<?php", "snappymail/v/3.3.3/static/x.js": "js", "data/VERSION": "x"})
	m, calls := newM(t, pkg, `"web","mail"`)
	st, err := m.Install(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || st.URL != "https://server.example.de/" {
		t.Fatalf("%+v", st)
	}
	code := m.p(CodeDir + "/" + Version)
	inc, _ := os.ReadFile(code + "/include.php")
	if !strings.Contains(string(inc), "APP_DATA_FOLDER_PATH', '"+DataDir+"/'") {
		t.Fatal("include.php fehlt")
	}
	if _, err := os.Stat(code + "/data"); err == nil {
		t.Fatal("data im Webroot")
	}
	pool, _ := os.ReadFile(m.p(poolPath("8.2")))
	if !strings.Contains(string(pool), "user = hserv-webmail") || !strings.Contains(string(pool), "open_basedir") {
		t.Fatalf("Pool: %s", pool)
	}
	vh, _ := os.ReadFile(m.p(vhostPath()))
	for _, want := range []string{"server_name server.example.de;", "deny all", "/etc/hserv/mail/tls.crt", "TLSv1.2"} {
		if !strings.Contains(string(vh), want) {
			t.Errorf("vhost ohne %q", want)
		}
	}
	dj, _ := os.ReadFile(m.p(DataDir + "/_data_/_default_/domains/default.json"))
	if !strings.Contains(string(dj), `"port": 993`) || !strings.Contains(string(dj), `"useAuth": true`) {
		t.Fatal("default.json falsch")
	}
	all := strings.Join(*calls, "\n")
	if !strings.Contains(all, "nginx -t") || !strings.Contains(all, "php-fpm8.2 -t") {
		t.Fatalf("keine Prüfung: %s", all)
	}
	if s, _ := m.Status(); !s.Installed {
		t.Fatal("Status")
	}
	if _, err := m.Install(context.Background()); err != nil {
		t.Fatalf("zweiter Lauf: %v", err)
	}
	if err := m.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Status(); s.Installed {
		t.Fatal("noch aktiv")
	}
}

func TestChecksumAndMail(t *testing.T) {
	m, _ := newM(t, tgz(t, map[string]string{"index.php": "x"}), `"web","mail"`)
	m.SHA256 = strings.Repeat("0", 64)
	if _, err := m.Install(context.Background()); !errors.Is(err, ErrChecksum) {
		t.Fatalf("Prüfsumme: %v", err)
	}
	m2, _ := newM(t, tgz(t, map[string]string{"index.php": "x"}), `"web"`)
	if _, err := m2.Install(context.Background()); !errors.Is(err, ErrNoMail) {
		t.Fatalf("ohne Mail: %v", err)
	}
}

func TestExtractTraversal(t *testing.T) {
	for _, bad := range []string{"../evil.php", "/etc/passwd", "a/../../x"} {
		if err := extract(tgz(t, map[string]string{bad: "x"}), t.TempDir()); err == nil {
			t.Errorf("%q entpackt", bad)
		}
	}
}
