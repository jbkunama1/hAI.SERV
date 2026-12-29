package setup

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/auth"
	"github.com/jbkunama1/hAI.SERV/internal/config"
)

func valid() Answers {
	return Answers{Hostname: "server.example.de", AdminEmail: "admin@example.de", AdminUser: "daniel",
		Password: "ein-sehr-langes-pw", Components: []string{"web"}, DNSMode: "extern"}
}

func TestValidate(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Answers){
		"host": func(a *Answers) { a.Hostname = "localhost" },
		"mail": func(a *Answers) { a.AdminEmail = "Daniel <a@b.de>" },
		"user": func(a *Answers) { a.AdminUser = "Root!" },
		"pw":   func(a *Answers) { a.Password = "kurz" },
		"comp": func(a *Answers) { a.Components = []string{"docker"} },
		"dns":  func(a *Answers) { a.DNSMode = "bind" },
	}
	for name, mod := range cases {
		a := valid()
		mod(&a)
		if a.Validate() == nil {
			t.Errorf("%s: ungültige Antwort akzeptiert", name)
		}
	}
}

func TestInteractive(t *testing.T) {
	in := strings.Join([]string{
		"",                 // Hostname: Vorgabe
		"keine-mail",       // ungültig → erneut
		"admin@example.de", // gültig
		"daniel",
		"n", "j", "n", "j", // mail, mariadb, postgresql, web (alphabetisch)
		"2", // cloudflare
	}, "\n") + "\n"
	pws := []string{"kurz", "ein-sehr-langes-pw", "ein-sehr-langes-pw"}
	p := &Prompter{In: bufio.NewReader(strings.NewReader(in)), Out: io.Discard, ReadPassword: func() (string, error) {
		s := pws[0]
		pws = pws[1:]
		return s, nil
	}}
	a, err := p.Interactive("server.example.de")
	if err != nil {
		t.Fatal(err)
	}
	if a.Hostname != "server.example.de" || a.AdminEmail != "admin@example.de" || a.DNSMode != "cloudflare" ||
		strings.Join(a.Components, ",") != "mariadb,web" || a.Password != "ein-sehr-langes-pw" {
		t.Fatalf("%+v", a)
	}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestApplyWritesConfig(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "a.sock")
	s := agent.New(sock, "inst-x", []uint32{uint32(os.Getuid())}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var got map[string]string
	s.MustRegister("packages.install", func(_ context.Context, p map[string]string) (map[string]string, error) {
		got = p
		return map[string]string{"packages": "nginx"}, nil
	})
	l, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx, l)

	cdir := filepath.Join(dir, "etc")
	if err := Apply(ctx, valid(), Options{Socket: sock, ConfigDir: cdir, Group: "gibt-es-nicht", Out: io.Discard}); err != nil {
		t.Fatal(err)
	}
	if got["components"] != "web" || got["mailname"] != "server.example.de" {
		t.Fatalf("Parameter %v", got)
	}
	var c config.Config
	var a config.Admin
	if err := config.ReadJSON(filepath.Join(cdir, "hserv.json"), &c); err != nil || c.InstanceID != "inst-x" {
		t.Fatalf("%+v %v", c, err)
	}
	if err := config.ReadJSON(filepath.Join(cdir, "admin.json"), &a); err != nil {
		t.Fatal(err)
	}
	if ok, _ := auth.Verify("ein-sehr-langes-pw", a.PasswordHash); !ok {
		t.Fatal("Passwort-Hash passt nicht")
	}
	raw, _ := os.ReadFile(filepath.Join(cdir, "admin.json"))
	if strings.Contains(string(raw), "ein-sehr-langes-pw") {
		t.Fatal("Klartext-Passwort in admin.json")
	}
}
