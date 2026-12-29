// Package totp implementiert zeitbasierte Einmalcodes nach RFC 6238 (SHA-1, 6 Stellen, 30 s).
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	Digits = 6
	Period = 30
	// Skew erlaubt einen Zeitschritt Abweichung in beide Richtungen.
	Skew = 1
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret erzeugt ein 160-Bit-Geheimnis in Base32.
func NewSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return enc.EncodeToString(b), nil
}

func decode(secret string) ([]byte, error) {
	return enc.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
}

// Code berechnet den Code für einen Zeitschritt.
func Code(secret string, counter uint64) (string, error) {
	key, err := decode(secret)
	if err != nil {
		return "", fmt.Errorf("ungültiges TOTP-Geheimnis: %w", err)
	}
	return hotp(key, counter, Digits), nil
}

func hotp(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, v%mod)
}

// Verify prüft code zum Zeitpunkt t. Zurück kommt der verwendete Zeitschritt,
// damit der Aufrufer Wiederholungen (Replay) ablehnen kann.
func Verify(secret, code string, t time.Time) (uint64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != Digits {
		return 0, false
	}
	key, err := decode(secret)
	if err != nil {
		return 0, false
	}
	now := uint64(t.Unix()) / Period
	for d := -Skew; d <= Skew; d++ {
		c := uint64(int64(now) + int64(d))
		if subtle.ConstantTimeCompare([]byte(hotp(key, c, Digits)), []byte(code)) == 1 {
			return c, true
		}
	}
	return 0, false
}

// URI liefert die otpauth-Adresse für Authenticator-Apps.
func URI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}
