package dbs

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fake struct {
	calls  []string
	stdin  []string
	failOn string
}

func (f *fake) run(_ context.Context, in []byte, name string, args ...string) ([]byte, error) {
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	f.stdin = append(f.stdin, string(in))
	if f.failOn != "" && strings.Contains(c+string(in), f.failOn) {
		return []byte("simuliert"), errors.New("exit 1")
	}
	return nil, nil
}

func newM(t *testing.T) (*Manager, *fake) {
	f := &fake{}
	return &Manager{Root: t.TempDir(), StatePath: "/var/lib/hserv/databases.json", Run: f.run}, f
}

func TestNames(t *testing.T) {
	for _, ok := range []string{"shop", "wp_blog1", "abc"} {
		if ValidName(ok) != nil {
			t.Errorf("%q abgelehnt", ok)
		}
	}
	for _, bad := range []string{"ab", "Shop", "1db", "a-b", "x`; DROP DATABASE mysql; --", "mysql", "postgres", "a'b", strings.Repeat("a", 33)} {
		if ValidName(bad) == nil {
			t.Errorf("%q angenommen", bad)
		}
	}
	for _, bad := range []string{"kurz", "mit'anfuehrung123456", "mit\"quote123456789", "mit leerzeichen 12345", "back\\slash123456789"} {
		if ValidPassword(bad) == nil {
			t.Errorf("Passwort %q angenommen", bad)
		}
	}
	p, _ := NewPassword()
	if ValidPassword(p) != nil || len(p) != 24 {
		t.Fatalf("erzeugtes Passwort ungültig: %q", p)
	}
}

func TestCreateMariaDB(t *testing.T) {
	m, f := newM(t)
	d, pw, err := m.Create(context.Background(), MariaDB, "shop", "", "example.de")
	if err != nil {
		t.Fatal(err)
	}
	if d.User != "shop" || len(pw) != 24 || d.Site != "example.de" {
		t.Fatalf("%+v %q", d, pw)
	}
	sql := f.stdin[0]
	for _, want := range []string{"CREATE DATABASE `shop`", "IDENTIFIED BY '" + pw + "'", "GRANT ALL PRIVILEGES ON `shop`.* TO 'shop'@'localhost'"} {
		if !strings.Contains(sql, want) {
			t.Errorf("SQL ohne %q:\n%s", want, sql)
		}
	}
	if !strings.HasPrefix(f.calls[0], "mariadb --batch") {
		t.Fatal(f.calls)
	}
	if _, _, err := m.Create(context.Background(), MariaDB, "shop", "", ""); err != ErrExists {
		t.Fatal(err)
	}
	l, _ := m.List()
	if len(l) != 1 {
		t.Fatal(l)
	}
}

func TestCreatePostgresAndPassword(t *testing.T) {
	m, f := newM(t)
	if _, _, err := m.Create(context.Background(), PostgreSQL, "app", "Ein-Sicheres-Passwort-42", ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.calls[0], "runuser -u postgres -- psql") || !strings.Contains(f.stdin[0], `CREATE ROLE "app" LOGIN PASSWORD 'Ein-Sicheres-Passwort-42'`) {
		t.Fatal(f.calls, f.stdin)
	}
	pw, err := m.SetPassword(context.Background(), PostgreSQL, "app", "")
	if err != nil || !strings.Contains(f.stdin[1], `ALTER ROLE "app" PASSWORD '`+pw+`'`) {
		t.Fatal(err, f.stdin)
	}
	if _, err := m.SetPassword(context.Background(), PostgreSQL, "fehlt", ""); err != ErrNotFound {
		t.Fatal(err)
	}
}

func TestCreateFailureRollsBack(t *testing.T) {
	m, f := newM(t)
	f.failOn = "CREATE DATABASE"
	if _, _, err := m.Create(context.Background(), MariaDB, "shop", "", ""); err == nil {
		t.Fatal("Fehler verschluckt")
	}
	if !strings.Contains(f.stdin[1], "DROP DATABASE IF EXISTS `shop`") {
		t.Fatal("keine Rücknahme", f.stdin)
	}
	if l, _ := m.List(); len(l) != 0 {
		t.Fatal("Zustand enthält fehlgeschlagene DB")
	}
}

func TestDeleteNeedsBackup(t *testing.T) {
	m, f := newM(t)
	ctx := context.Background()
	m.Create(ctx, MariaDB, "shop", "", "")
	f.failOn = "mariadb-dump"
	if _, err := m.Delete(ctx, MariaDB, "shop"); err == nil {
		t.Fatal("ohne Sicherung gelöscht")
	}
	for _, s := range f.stdin {
		if strings.Contains(s, "DROP DATABASE") {
			t.Fatal("DROP trotz fehlgeschlagener Sicherung")
		}
	}
	f.failOn = ""
	dump, err := m.Delete(ctx, MariaDB, "shop")
	if err != nil || !strings.HasPrefix(dump, "/var/lib/hserv/trash/db-mariadb-shop-") {
		t.Fatal(dump, err)
	}
	if l, _ := m.List(); len(l) != 0 {
		t.Fatal(l)
	}
}

func TestBadEngine(t *testing.T) {
	m, _ := newM(t)
	if _, _, err := m.Create(context.Background(), "mongodb", "shop", "", ""); err != ErrBadEngine {
		t.Fatal(err)
	}
}
