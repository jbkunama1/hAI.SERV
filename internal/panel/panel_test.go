package panel

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/admin"
	"github.com/jbkunama1/hAI.SERV/internal/auth"
	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/totp"
)

const pw = "ein-sehr-langes-pw"

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
var secretRe = regexp.MustCompile(`class="secret">([A-Z2-7 ]+)<`)

type env struct {
	t     *testing.T
	srv   *httptest.Server
	c     *http.Client
	path  string
	now   time.Time
	panel *Server
}

func setup(t *testing.T) *env {
	t.Helper()
	p := filepath.Join(t.TempDir(), "admin.json")
	h, _ := auth.Hash(pw)
	if err := config.WriteJSON(p, config.Admin{Username: "daniel", PasswordHash: h}, 0o640); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, path: p, now: time.Unix(1_800_000_000, 0)}
	e.panel = New(Server{Config: config.Config{Hostname: "server.example.de", Components: []string{"web"}, InstanceID: "inst-1"},
		AdminPath: p, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return e.now },
		Enroll:      func(_ context.Context, u, s, c string) error { return admin.EnrollTOTP(p, u, s, c, e.now) },
		AgentStatus: func(context.Context) (map[string]string, error) { return map[string]string{"version": "test"}, nil }})
	e.srv = httptest.NewTLSServer(e.panel.Handler())
	t.Cleanup(e.srv.Close)
	e.c = e.srv.Client()
	e.c.Jar, _ = cookiejar.New(nil)
	return e
}

func (e *env) get(path string) (int, string, string) {
	res, err := e.c.Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Request.URL.Path, string(b)
}

func (e *env) post(path string, v url.Values) (int, string, string) {
	res, err := e.c.PostForm(e.srv.URL+path, v)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Request.URL.Path, string(b)
}

func (e *env) code(secret string) string {
	c, _ := totp.Code(secret, uint64(e.now.Unix())/totp.Period)
	return c
}

func csrf(t *testing.T, body string) string {
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("kein CSRF-Token")
	}
	return m[1]
}

func TestFullLoginFlow(t *testing.T) {
	e := setup(t)
	if _, p, _ := e.get("/"); p != "/login" {
		t.Fatalf("ohne Login nicht umgeleitet: %s", p)
	}
	_, p, body := e.post("/login", url.Values{"username": {"daniel"}, "password": {pw}})
	if p != "/2fa/setup" {
		t.Fatalf("erwartet Einrichtung, bin auf %s", p)
	}
	m := secretRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("kein Schlüssel angezeigt")
	}
	secret := strings.ReplaceAll(m[1], " ", "")
	tok := csrf(t, body)

	if code, _, _ := e.post("/2fa/setup", url.Values{"code": {e.code(secret)}}); code != http.StatusForbidden {
		t.Fatalf("ohne CSRF: %d", code)
	}
	code, p, body := e.post("/2fa/setup", url.Values{"csrf": {tok}, "code": {e.code(secret)}})
	if code != 200 || p != "/" || !strings.Contains(body, "server.example.de") || !strings.Contains(body, "inst-1") {
		t.Fatalf("Dashboard nicht erreicht: %d %s", code, p)
	}
	a, _ := admin.Load(e.path)
	if !a.TOTPEnrolled {
		t.Fatal("2FA nicht gespeichert")
	}

	// Abmelden und erneut mit Code anmelden
	_, p, _ = e.post("/logout", url.Values{"csrf": {csrf(t, body)}})
	if p != "/login" {
		t.Fatalf("Logout: %s", p)
	}
	_, p, body = e.post("/login", url.Values{"username": {"daniel"}, "password": {pw}})
	if p != "/2fa" {
		t.Fatalf("erwartet Code-Abfrage: %s", p)
	}
	// gleicher Code wie bei der Einrichtung → Replay, abgelehnt
	if code, _, _ := e.post("/2fa", url.Values{"csrf": {csrf(t, body)}, "code": {e.code(secret)}}); code != http.StatusUnauthorized {
		t.Fatalf("Replay akzeptiert: %d", code)
	}
	e.now = e.now.Add(30 * time.Second)
	_, p, _ = e.post("/2fa", url.Values{"csrf": {csrf(t, body)}, "code": {e.code(secret)}})
	if p != "/" {
		t.Fatalf("Login mit Code fehlgeschlagen: %s", p)
	}
}

func TestLockout(t *testing.T) {
	e := setup(t)
	for i := 0; i < MaxFailures; i++ {
		if code, _, _ := e.post("/login", url.Values{"username": {"daniel"}, "password": {"falsch-falsch"}}); code != http.StatusUnauthorized {
			t.Fatalf("Versuch %d: %d", i, code)
		}
	}
	if code, _, _ := e.post("/login", url.Values{"username": {"daniel"}, "password": {pw}}); code != http.StatusTooManyRequests {
		t.Fatalf("keine Sperre: %d", code)
	}
	e.now = e.now.Add(LockWindow + time.Second)
	if _, p, _ := e.post("/login", url.Values{"username": {"daniel"}, "password": {pw}}); p != "/2fa/setup" {
		t.Fatalf("nach Ablauf weiter gesperrt: %s", p)
	}
}

func TestUnknownUserAndHeaders(t *testing.T) {
	e := setup(t)
	res, err := e.c.PostForm(e.srv.URL+"/login", url.Values{"username": {"eve"}, "password": {pw}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unbekannter Benutzer: %d", res.StatusCode)
	}
	for _, h := range []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options"} {
		if res.Header.Get(h) == "" {
			t.Errorf("Header %s fehlt", h)
		}
	}
}

func TestCookieFlags(t *testing.T) {
	e := setup(t)
	c := &http.Client{Transport: e.c.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.PostForm(e.srv.URL+"/login", url.Values{"username": {"daniel"}, "password": {pw}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	sc := res.Header.Get("Set-Cookie")
	for _, f := range []string{CookieName + "=", "Secure", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(sc, f) {
			t.Errorf("Cookie ohne %s: %s", f, sc)
		}
	}
}

func TestForeignOriginRejected(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/login", strings.NewReader("username=daniel&password="+pw))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	res, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("fremde Herkunft: %d", res.StatusCode)
	}
}
