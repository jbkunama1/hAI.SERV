package tlsutil

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureSelfSigned(t *testing.T) {
	d := t.TempDir()
	c, k := filepath.Join(d, "tls", "panel.crt"), filepath.Join(d, "tls", "panel.key")
	created, err := EnsureSelfSigned(c, k, "server.example.de", -1)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	if fi, _ := os.Stat(k); fi.Mode().Perm() != 0o640 {
		t.Fatalf("Schlüsselrechte %v", fi.Mode().Perm())
	}
	if again, _ := EnsureSelfSigned(c, k, "server.example.de", -1); again {
		t.Fatal("bestehendes Zertifikat wurde überschrieben")
	}
	cfg, err := ServerConfig(c, k)
	if err != nil || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatal(err)
	}
}
