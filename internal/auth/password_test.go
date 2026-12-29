package auth

import (
	"strings"
	"testing"
)

func TestHashVerify(t *testing.T) {
	h, err := Hash("richtig-langes-Passwort")
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$") {
		t.Fatalf("%q %v", h, err)
	}
	if ok, _ := Verify("richtig-langes-Passwort", h); !ok {
		t.Fatal("richtiges Passwort abgelehnt")
	}
	if ok, _ := Verify("falsch", h); ok {
		t.Fatal("falsches Passwort akzeptiert")
	}
	h2, _ := Hash("richtig-langes-Passwort")
	if h == h2 {
		t.Fatal("Salt wird nicht verwendet")
	}
}

func TestStrength(t *testing.T) {
	if CheckStrength("kurz") == nil {
		t.Fatal("kurzes Passwort akzeptiert")
	}
	if CheckStrength("zwölf-zeichen") != nil {
		t.Fatal("gültiges Passwort abgelehnt")
	}
}
