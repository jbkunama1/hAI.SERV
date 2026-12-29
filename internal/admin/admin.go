// Package admin verwaltet das Admin-Konto in /etc/hserv/admin.json.
package admin

import (
	"errors"
	"os"
	"syscall"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/totp"
)

// Fehler beim Einrichten der Zwei-Faktor-Anmeldung.
var (
	ErrWrongUser       = errors.New("unbekannter Benutzer")
	ErrAlreadyEnrolled = errors.New("Zwei-Faktor-Anmeldung ist bereits eingerichtet")
	ErrBadCode         = errors.New("Code ist falsch")
)

// Load liest das Admin-Konto.
func Load(path string) (config.Admin, error) {
	var a config.Admin
	return a, config.ReadJSON(path, &a)
}

// EnrollTOTP speichert das TOTP-Geheimnis, wenn der Code dazu passt.
// Ein bestehendes Geheimnis wird nie überschrieben (Zurücksetzen nur als root per CLI).
func EnrollTOTP(path, username, secret, code string, now time.Time) error {
	a, err := Load(path)
	if err != nil {
		return err
	}
	if a.Username != username {
		return ErrWrongUser
	}
	if a.TOTPEnrolled {
		return ErrAlreadyEnrolled
	}
	if _, ok := totp.Verify(secret, code, now); !ok {
		return ErrBadCode
	}
	a.TOTPSecret, a.TOTPEnrolled = secret, true
	return save(path, a)
}

// ResetTOTP entfernt die Zwei-Faktor-Anmeldung (nur root).
func ResetTOTP(path string) error {
	a, err := Load(path)
	if err != nil {
		return err
	}
	a.TOTPSecret, a.TOTPEnrolled = "", false
	return save(path, a)
}

// save schreibt die Datei und behält Rechte und Gruppe bei.
func save(path string, a config.Admin) error {
	perm, gid := os.FileMode(0o640), -1
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			gid = int(st.Gid)
		}
	}
	if err := config.WriteJSON(path, a, perm); err != nil {
		return err
	}
	if gid >= 0 && os.Geteuid() == 0 {
		return os.Chown(path, 0, gid)
	}
	return nil
}
