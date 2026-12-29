package admin

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/totp"
)

func TestEnrollTOTP(t *testing.T) {
	p := filepath.Join(t.TempDir(), "admin.json")
	if err := config.WriteJSON(p, config.Admin{Username: "daniel", PasswordHash: "x"}, 0o640); err != nil {
		t.Fatal(err)
	}
	s, _ := totp.NewSecret()
	now := time.Now()
	code, _ := totp.Code(s, uint64(now.Unix())/totp.Period)
	if err := EnrollTOTP(p, "eve", s, code, now); err != ErrWrongUser {
		t.Fatal(err)
	}
	if err := EnrollTOTP(p, "daniel", s, "000000", now); err != ErrBadCode && code != "000000" {
		t.Fatal(err)
	}
	if err := EnrollTOTP(p, "daniel", s, code, now); err != nil {
		t.Fatal(err)
	}
	if err := EnrollTOTP(p, "daniel", s, code, now); err != ErrAlreadyEnrolled {
		t.Fatal("Überschreiben möglich:", err)
	}
	a, _ := Load(p)
	if !a.TOTPEnrolled || a.TOTPSecret != s || a.PasswordHash != "x" {
		t.Fatalf("%+v", a)
	}
	if err := ResetTOTP(p); err != nil {
		t.Fatal(err)
	}
	if a, _ = Load(p); a.TOTPEnrolled || a.TOTPSecret != "" {
		t.Fatal("Reset hat nicht gewirkt")
	}
}
