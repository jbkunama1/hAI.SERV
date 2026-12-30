// Package dbs verwaltet Datenbanken und Datenbankbenutzer in MariaDB und PostgreSQL.
// SQL wird nur mit streng geprüften Namen und Passwörtern erzeugt und per stdin
// an die Kommandozeilenwerkzeuge übergeben – nie über eine Shell.
package dbs

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/packages"
)

// Engines.
const (
	MariaDB    = "mariadb"
	PostgreSQL = "postgresql"
)

// Database ist eine verwaltete Datenbank mit genau einem Benutzer gleichen Namens.
type Database struct {
	Engine  string    `json:"engine"`
	Name    string    `json:"name"`
	User    string    `json:"user"`
	Site    string    `json:"site,omitempty"`
	Created time.Time `json:"created"`
}

// Fehler.
var (
	ErrBadName     = errors.New("Name: 3–32 Zeichen, a–z, 0–9 und _, beginnt mit Buchstabe")
	ErrReserved    = errors.New("dieser Name ist reserviert")
	ErrBadEngine   = errors.New("Datenbank muss mariadb oder postgresql sein")
	ErrExists      = errors.New("Datenbank ist bereits angelegt")
	ErrNotFound    = errors.New("Datenbank nicht gefunden")
	ErrBadPassword = errors.New("Passwort: 16–128 Zeichen aus A–Z, a–z, 0–9 und . _ - ~ ! @ # % ^ * + =")
)

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)
	pwRe   = regexp.MustCompile(`^[A-Za-z0-9._~!@#%^*+=-]{16,128}$`)
	// Passwörter, die wir selbst erzeugen, kommen nur aus diesem Alphabet.
	pwAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	reserved   = map[string]bool{"mysql": true, "information_schema": true, "performance_schema": true, "sys": true,
		"root": true, "postgres": true, "template0": true, "template1": true, "debian_sys_maint": true, "mariadb_sys": true}
)

// ValidName prüft Datenbank- und Benutzernamen.
func ValidName(n string) error {
	if !nameRe.MatchString(n) {
		return ErrBadName
	}
	if reserved[n] {
		return ErrReserved
	}
	return nil
}

// ValidPassword prüft ein vom Benutzer vergebenes Passwort.
func ValidPassword(p string) error {
	if !pwRe.MatchString(p) {
		return ErrBadPassword
	}
	return nil
}

// NewPassword erzeugt ein zufälliges Passwort mit 24 Zeichen.
func NewPassword() (string, error) {
	b := make([]byte, 24)
	max := big.NewInt(int64(len(pwAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = pwAlphabet[n.Int64()]
	}
	return string(b), nil
}

// Manager verwaltet die Datenbanken.
type Manager struct {
	Root      string
	StatePath string
	Run       packages.Runner
	Now       func() time.Time

	mu sync.Mutex
}

func (m *Manager) p(path string) string { return filepath.Join(m.Root, path) }

func (m *Manager) load() (map[string]Database, error) {
	s := map[string]Database{}
	err := config.ReadJSON(m.p(m.StatePath), &s)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	return s, err
}

func key(engine, name string) string { return engine + "/" + name }

// List liefert alle Datenbanken.
func (m *Manager) List() ([]Database, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return nil, err
	}
	out := make([]Database, 0, len(s))
	for _, d := range s {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return key(out[i].Engine, out[i].Name) < key(out[j].Engine, out[j].Name) })
	return out, nil
}

// sql führt SQL als Administrator aus.
func (m *Manager) sql(ctx context.Context, engine, script string) error {
	var out []byte
	var err error
	switch engine {
	case MariaDB:
		out, err = m.Run(ctx, []byte(script), "mariadb", "--batch", "--protocol=socket", "--user=root")
	case PostgreSQL:
		out, err = m.Run(ctx, []byte(script), "runuser", "-u", "postgres", "--", "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", "postgres")
	default:
		return ErrBadEngine
	}
	if err != nil {
		return fmt.Errorf("%s: %v: %s", engine, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func createSQL(engine, name, pw string) string {
	if engine == MariaDB {
		return fmt.Sprintf("CREATE DATABASE `%[1]s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"+
			"CREATE USER '%[1]s'@'localhost' IDENTIFIED BY '%[2]s';\n"+
			"GRANT ALL PRIVILEGES ON `%[1]s`.* TO '%[1]s'@'localhost';\n"+
			"CREATE USER '%[1]s'@'127.0.0.1' IDENTIFIED BY '%[2]s';\n"+
			"GRANT ALL PRIVILEGES ON `%[1]s`.* TO '%[1]s'@'127.0.0.1';\n", name, pw)
	}
	return fmt.Sprintf("CREATE ROLE \"%[1]s\" LOGIN PASSWORD '%[2]s';\n"+
		"CREATE DATABASE \"%[1]s\" OWNER \"%[1]s\" ENCODING 'UTF8' TEMPLATE template0;\n"+
		"REVOKE ALL ON DATABASE \"%[1]s\" FROM PUBLIC;\n", name, pw)
}

func passwordSQL(engine, name, pw string) string {
	if engine == MariaDB {
		return fmt.Sprintf("ALTER USER '%[1]s'@'localhost' IDENTIFIED BY '%[2]s';\nALTER USER '%[1]s'@'127.0.0.1' IDENTIFIED BY '%[2]s';\n", name, pw)
	}
	return fmt.Sprintf("ALTER ROLE \"%s\" PASSWORD '%s';\n", name, pw)
}

func dropSQL(engine, name string) string {
	if engine == MariaDB {
		return fmt.Sprintf("DROP DATABASE IF EXISTS `%[1]s`;\nDROP USER IF EXISTS '%[1]s'@'localhost';\nDROP USER IF EXISTS '%[1]s'@'127.0.0.1';\n", name)
	}
	return fmt.Sprintf("DROP DATABASE IF EXISTS \"%[1]s\" WITH (FORCE);\nDROP ROLE IF EXISTS \"%[1]s\";\n", name)
}

func checkEngine(e string) error {
	if e != MariaDB && e != PostgreSQL {
		return ErrBadEngine
	}
	return nil
}

// Create legt Datenbank und Benutzer an. Ist pw leer, wird ein Passwort erzeugt.
// Das Passwort wird nur einmal zurückgegeben und nirgends gespeichert.
func (m *Manager) Create(ctx context.Context, engine, name, pw, site string) (Database, string, error) {
	if err := checkEngine(engine); err != nil {
		return Database{}, "", err
	}
	if err := ValidName(name); err != nil {
		return Database{}, "", err
	}
	if pw == "" {
		var err error
		if pw, err = NewPassword(); err != nil {
			return Database{}, "", err
		}
	} else if err := ValidPassword(pw); err != nil {
		return Database{}, "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return Database{}, "", err
	}
	if _, ok := s[key(engine, name)]; ok {
		return Database{}, "", ErrExists
	}
	if err := m.sql(ctx, engine, createSQL(engine, name, pw)); err != nil {
		_ = m.sql(context.Background(), engine, dropSQL(engine, name))
		return Database{}, "", err
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	d := Database{Engine: engine, Name: name, User: name, Site: site, Created: now().UTC()}
	s[key(engine, name)] = d
	if err := config.WriteJSON(m.p(m.StatePath), s, 0o640); err != nil {
		return Database{}, "", err
	}
	return d, pw, nil
}

// SetPassword setzt ein neues Passwort (leer = zufällig) und gibt es zurück.
func (m *Manager) SetPassword(ctx context.Context, engine, name, pw string) (string, error) {
	if pw == "" {
		var err error
		if pw, err = NewPassword(); err != nil {
			return "", err
		}
	} else if err := ValidPassword(pw); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return "", err
	}
	if _, ok := s[key(engine, name)]; !ok {
		return "", ErrNotFound
	}
	return pw, m.sql(ctx, engine, passwordSQL(engine, name, pw))
}

// Delete sichert die Datenbank nach /var/lib/hserv/trash und löscht sie dann.
func (m *Manager) Delete(ctx context.Context, engine, name string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return "", err
	}
	if _, ok := s[key(engine, name)]; !ok {
		return "", ErrNotFound
	}
	trash := "/var/lib/hserv/trash"
	if err := os.MkdirAll(m.p(trash), 0o700); err != nil {
		return "", err
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	dump := fmt.Sprintf("%s/db-%s-%s-%s.sql", trash, engine, name, now().UTC().Format("20060102-150405"))
	var out []byte
	if engine == MariaDB {
		out, err = m.Run(ctx, nil, "mariadb-dump", "--protocol=socket", "--user=root", "--single-transaction", "--routines", "--result-file="+dump, name)
	} else {
		out, err = m.Run(ctx, nil, "runuser", "-u", "postgres", "--", "pg_dump", "--no-owner", "-f", "/tmp/hserv-dump-"+name+".sql", name)
		if err == nil {
			if b, rerr := os.ReadFile(m.p("/tmp/hserv-dump-" + name + ".sql")); rerr == nil {
				err = os.WriteFile(m.p(dump), b, 0o600)
				os.Remove(m.p("/tmp/hserv-dump-" + name + ".sql"))
			} else {
				err = rerr
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("Sicherung vor dem Löschen fehlgeschlagen – nichts gelöscht: %v %s", err, strings.TrimSpace(string(out)))
	}
	if err := m.sql(ctx, engine, dropSQL(engine, name)); err != nil {
		return "", err
	}
	delete(s, key(engine, name))
	return dump, config.WriteJSON(m.p(m.StatePath), s, 0o640)
}
