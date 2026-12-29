package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteReadJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x", "admin.json")
	if err := WriteJSON(p, Admin{Username: "daniel", PasswordHash: "$argon2id$x"}, 0o640); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("Rechte %v", fi.Mode().Perm())
	}
	var a Admin
	if err := ReadJSON(p, &a); err != nil || a.Username != "daniel" {
		t.Fatalf("%+v %v", a, err)
	}
}
