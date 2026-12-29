package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// Testvektoren aus RFC 6238, Anhang B (SHA-1, 8 Stellen).
func TestRFC6238(t *testing.T) {
	key := []byte("12345678901234567890")
	cases := map[int64]string{59: "94287082", 1111111109: "07081804", 1234567890: "89005924", 2000000000: "69279037"}
	for ts, want := range cases {
		if got := hotp(key, uint64(ts)/Period, 8); got != want {
			t.Errorf("t=%d: %s, erwartet %s", ts, got, want)
		}
	}
}

func TestVerify(t *testing.T) {
	s, err := NewSecret()
	if err != nil || len(s) != 32 {
		t.Fatalf("%q %v", s, err)
	}
	now := time.Unix(1_700_000_000, 0)
	c, _ := Code(s, uint64(now.Unix())/Period)
	if _, ok := Verify(s, c, now); !ok {
		t.Fatal("gültiger Code abgelehnt")
	}
	if _, ok := Verify(s, c, now.Add(31*time.Second)); !ok {
		t.Fatal("Code im Nachbarfenster abgelehnt")
	}
	if _, ok := Verify(s, c, now.Add(5*time.Minute)); ok {
		t.Fatal("alter Code akzeptiert")
	}
	if _, ok := Verify(s, "abcdef", now); ok {
		t.Fatal("Unsinn akzeptiert")
	}
	_ = base32.StdEncoding
}

func TestURI(t *testing.T) {
	u := URI("hAI.SERV", "daniel", "ABC")
	if !strings.HasPrefix(u, "otpauth://totp/hAI.SERV:daniel?") || !strings.Contains(u, "secret=ABC") {
		t.Fatal(u)
	}
}
