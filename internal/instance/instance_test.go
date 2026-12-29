package instance

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateIsStable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "instance_id")
	a, err := LoadOrCreate(p)
	if err != nil {
		t.Fatal(err)
	}
	if !idRe.MatchString(a) {
		t.Fatalf("keine UUIDv4: %q", a)
	}
	b, err := LoadOrCreate(p)
	if err != nil || a != b {
		t.Fatalf("Kennung nicht stabil: %q %q %v", a, b, err)
	}
}

func TestRejectsGarbage(t *testing.T) {
	p := filepath.Join(t.TempDir(), "instance_id")
	if err := os.WriteFile(p, []byte("kaputt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(p); err == nil {
		t.Fatal("ungültige Kennung wurde akzeptiert")
	}
}
