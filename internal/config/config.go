// Package config liest und schreibt die Konfiguration von hAI.SERV.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Standardpfade.
const (
	Dir        = "/etc/hserv"
	ConfigFile = Dir + "/hserv.json"
	AdminFile  = Dir + "/admin.json"
)

// Config ist die Server-Konfiguration (keine Geheimnisse).
type Config struct {
	Hostname   string    `json:"hostname"`
	AdminEmail string    `json:"admin_email"`
	Components []string  `json:"components"`
	DNSMode    string    `json:"dns_mode"`
	PanelPort  int       `json:"panel_port"`
	ACMEURL    string    `json:"acme_directory,omitempty"`
	ACMECA     string    `json:"acme_ca_file,omitempty"`
	InstanceID string    `json:"instance_id"`
	SetupAt    time.Time `json:"setup_at"`
}

// Admin ist das erste Admin-Konto. Das Passwort liegt nur als Argon2id-Hash vor.
type Admin struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	TOTPEnrolled bool   `json:"totp_enrolled"`
	TOTPSecret   string `json:"totp_secret,omitempty"`
}

// WriteJSON schreibt v atomar mit den angegebenen Rechten.
func WriteJSON(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadJSON liest eine JSON-Datei nach v.
func ReadJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
