// Package auth enthält Passwort-Hashing mit Argon2id.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Parameter nach OWASP-Empfehlung für Argon2id.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16
	// MinPasswordLen ist die Mindestlänge für Admin-Passwörter.
	MinPasswordLen = 12
)

var b64 = base64.RawStdEncoding

// CheckStrength prüft die Mindestanforderungen an ein Passwort.
func CheckStrength(pw string) error {
	if utf8.RuneCountInString(pw) < MinPasswordLen {
		return fmt.Errorf("Passwort muss mindestens %d Zeichen haben", MinPasswordLen)
	}
	if len(pw) > 1024 {
		return errors.New("Passwort ist zu lang")
	}
	return nil
}

// Hash erzeugt einen PHC-String: $argon2id$v=19$m=65536,t=3,p=2$salt$hash
func Hash(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify vergleicht ein Passwort in konstanter Zeit mit einem PHC-String.
func Verify(pw, phc string) (bool, error) {
	p := strings.Split(phc, "$")
	if len(p) != 6 || p[1] != "argon2id" {
		return false, errors.New("unbekanntes Hash-Format")
	}
	var v int
	var m uint32
	var t uint32
	var th uint8
	if _, err := fmt.Sscanf(p[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errors.New("unbekannte Argon2-Version")
	}
	if _, err := fmt.Sscanf(p[3], "m=%d,t=%d,p=%d", &m, &t, &th); err != nil {
		return false, errors.New("ungültige Parameter")
	}
	salt, err := b64.DecodeString(p[4])
	if err != nil {
		return false, err
	}
	want, err := b64.DecodeString(p[5])
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, th, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
