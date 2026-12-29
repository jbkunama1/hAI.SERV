package panel

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/sites"
)

type fakeSites struct{ m []sites.Site }

func (f *fakeSites) List(context.Context) ([]sites.Site, error) { return f.m, nil }
func (f *fakeSites) CreateDomain(_ context.Context, n string, www bool) error {
	for _, s := range f.m {
		if s.Name == n {
			return sites.ErrExists
		}
	}
	f.m = append(f.m, sites.Site{Name: n, WWW: www, PHP: "8.4", DocRoot: "/var/www/" + n + "/htdocs"})
	return nil
}
func (f *fakeSites) CreateSubdomain(_ context.Context, n, p string) error {
	if !strings.HasSuffix(n, "."+p) {
		return sites.ErrBadParent
	}
	f.m = append(f.m, sites.Site{Name: n, Parent: p, PHP: "8.4"})
	return nil
}
func (f *fakeSites) Delete(_ context.Context, n string, _ bool) error {
	for i, s := range f.m {
		if s.Name == n {
			f.m = append(f.m[:i], f.m[i+1:]...)
			return nil
		}
	}
	return errors.New("nicht gefunden")
}

// login meldet sich vollständig an und liefert die Seite danach.
func login(t *testing.T, e *env) string {
	_, _, body := e.post("/login", url.Values{"username": {"daniel"}, "password": {pw}})
	secret := strings.ReplaceAll(secretRe.FindStringSubmatch(body)[1], " ", "")
	_, p, body := e.post("/2fa/setup", url.Values{"csrf": {csrf(t, body)}, "code": {e.code(secret)}})
	if p != "/" {
		t.Fatalf("Login fehlgeschlagen: %s", p)
	}
	e.now = e.now.Add(time.Second)
	return body
}

func TestDomainsPage(t *testing.T) {
	e := setup(t)
	f := &fakeSites{}
	e.panel.Sites = f
	if _, p, _ := e.get("/domains"); p != "/login" {
		t.Fatal("Domains ohne Login erreichbar")
	}
	login(t, e)
	_, _, body := e.get("/domains")
	tok := csrf(t, body)

	code, _, body := e.post("/domains/add", url.Values{"csrf": {tok}, "name": {"Example.DE "}, "www": {"on"}})
	if code != 200 || !strings.Contains(body, "example.de wurde angelegt") || len(f.m) != 1 || !f.m[0].WWW {
		t.Fatalf("Anlegen: %d %+v", code, f.m)
	}
	code, _, body = e.post("/domains/add", url.Values{"csrf": {tok}, "name": {"blog"}, "parent": {"example.de"}})
	if code != 200 || len(f.m) != 2 || f.m[1].Name != "blog.example.de" {
		t.Fatalf("Subdomain: %d %+v", code, f.m)
	}
	if !strings.Contains(body, "└ ") {
		t.Fatal("Subdomain nicht eingerückt")
	}
	if code, _, _ := e.post("/domains/add", url.Values{"csrf": {tok}, "name": {"example.de"}}); code != 400 {
		t.Fatalf("doppelt: %d", code)
	}
	if code, _, _ := e.post("/domains/delete", url.Values{"csrf": {tok}, "name": {"blog.example.de"}, "confirm": {"blog"}}); code != 400 || len(f.m) != 2 {
		t.Fatal("ohne richtige Bestätigung gelöscht")
	}
	if code, _, _ := e.post("/domains/delete", url.Values{"name": {"blog.example.de"}, "confirm": {"blog.example.de"}}); code != 403 {
		t.Fatalf("ohne CSRF: %d", code)
	}
	code, _, _ = e.post("/domains/delete", url.Values{"csrf": {tok}, "name": {"blog.example.de"}, "confirm": {"blog.example.de"}})
	if code != 200 || len(f.m) != 1 {
		t.Fatalf("Löschen: %d %+v", code, f.m)
	}
}
