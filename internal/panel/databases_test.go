package panel

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/jbkunama1/hAI.SERV/internal/dbs"
)

type fakeDBs struct{ m []dbs.Database }

func (f *fakeDBs) List(context.Context) ([]dbs.Database, error) { return f.m, nil }
func (f *fakeDBs) Create(_ context.Context, e, n, pw, site string) (string, error) {
	if err := dbs.ValidName(n); err != nil {
		return "", err
	}
	f.m = append(f.m, dbs.Database{Engine: e, Name: n, User: n, Site: site})
	return "Zufall-Passwort-123456", nil
}
func (f *fakeDBs) SetPassword(context.Context, string, string, string) (string, error) {
	return "Neues-Passwort-1234567", nil
}
func (f *fakeDBs) Delete(_ context.Context, _, n string) (string, error) {
	f.m = nil
	return "/var/lib/hserv/trash/db-x.sql", nil
}

func TestDatabasesPage(t *testing.T) {
	e := setup(t)
	f := &fakeDBs{}
	e.panel.DBs = f
	e.panel.Config.Components = []string{"web", "mariadb", "postgresql"}
	if _, p, _ := e.get("/databases"); p != "/login" {
		t.Fatal("ohne Login erreichbar")
	}
	login(t, e)
	_, _, body := e.get("/databases")
	if !strings.Contains(body, `value="postgresql"`) {
		t.Fatal("PostgreSQL nicht wählbar")
	}
	tok := csrf(t, body)
	code, _, body := e.post("/databases/add", url.Values{"csrf": {tok}, "engine": {"mariadb"}, "name": {"shop"}})
	if code != 200 || !strings.Contains(body, "Zufall-Passwort-123456") || len(f.m) != 1 {
		t.Fatalf("Anlegen: %d", code)
	}
	// Passwort erscheint beim nächsten Aufruf nicht mehr
	if _, _, body := e.get("/databases"); strings.Contains(body, "Zufall-Passwort-123456") {
		t.Fatal("Passwort wird dauerhaft angezeigt")
	}
	if code, _, _ := e.post("/databases/add", url.Values{"csrf": {tok}, "engine": {"mariadb"}, "name": {"x'; DROP"}}); code != 400 {
		t.Fatalf("ungültiger Name: %d", code)
	}
	if _, _, body := e.post("/databases/password", url.Values{"csrf": {tok}, "engine": {"mariadb"}, "name": {"shop"}}); !strings.Contains(body, "Neues-Passwort-1234567") {
		t.Fatal("neues Passwort fehlt")
	}
	if code, _, _ := e.post("/databases/delete", url.Values{"csrf": {tok}, "engine": {"mariadb"}, "name": {"shop"}, "confirm": {"falsch"}}); code != 400 || len(f.m) != 1 {
		t.Fatal("ohne Bestätigung gelöscht")
	}
	if _, _, body := e.post("/databases/delete", url.Values{"csrf": {tok}, "engine": {"mariadb"}, "name": {"shop"}, "confirm": {"shop"}}); !strings.Contains(body, "Sicherung") || len(f.m) != 0 {
		t.Fatal("Löschen fehlgeschlagen")
	}
}
