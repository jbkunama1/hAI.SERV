package mail

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/jbkunama1/hAI.SERV/internal/config"
)

type fake struct {
	calls  []string
	failOn string
}

func (f *fake) run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	if f.failOn != "" && strings.Contains(c, f.failOn) {
		return []byte("simuliert"), errors.New("exit 1")
	}
	return nil, nil
}

// newM legt einen Manager mit bereits eingerichteter Domain a.de an, damit die
// Grundeinrichtung (die einen echten vmail-Benutzer braucht) übersprungen wird.
func newM(t *testing.T) (*Manager, *fake) {
	f := &fake{}
	m := &Manager{Root: t.TempDir(), StatePath: "/var/lib/hserv/mail.json", Run: f.run}
	s := State{Domains: map[string]Domain{"a.de": {Name: "a.de"}}}
	if err := config.WriteJSON(m.p(m.StatePath), s, 0o640); err != nil {
		t.Fatal(err)
	}
	return m, f
}

func read(t *testing.T, m *Manager, p string) string {
	b, err := os.ReadFile(m.p(p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseAddress(t *testing.T) {
	for _, ok := range []string{"info@a.de", "max.muster+x@sub.a.de"} {
		if _, _, err := ParseAddress(ok); err != nil {
			t.Errorf("%q abgelehnt: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a.de", "@a.de", "x@", "a b@a.de", "a@b@a.de", ".x@a.de", "x@a.de\nbcc@b.de", "x:y@a.de"} {
		if _, _, err := ParseAddress(bad); err == nil {
			t.Errorf("%q angenommen", bad)
		}
	}
	if checkPassword("kurz") == nil || checkPassword("mit:doppelpunkt1234") == nil || checkPassword("zeile\numbruch12345") == nil {
		t.Fatal("schlechtes Passwort angenommen")
	}
	p, _ := NewPassword()
	if checkPassword(p) != nil {
		t.Fatalf("erzeugtes Passwort ungültig: %q", p)
	}
}

func TestMailboxLifecycle(t *testing.T) {
	m, f := newM(t)
	ctx := context.Background()
	pw, err := m.AddMailbox(ctx, "info@a.de", "", 500)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddMailbox(ctx, "info@a.de", "", 0); !errors.Is(err, ErrExists) {
		t.Fatalf("doppelt: %v", err)
	}
	if _, err := m.AddMailbox(ctx, "x@fremd.de", "", 0); !errors.Is(err, ErrNotMailDomain) {
		t.Fatalf("fremde Domain: %v", err)
	}
	users := read(t, m, UsersFile)
	if !strings.Contains(users, "info@a.de:{BLF-CRYPT}$2") || !strings.Contains(users, "userdb_quota_rule=*:storage=500M") {
		t.Fatalf("users: %s", users)
	}
	if strings.Contains(users, pw) {
		t.Fatal("Klartextpasswort in der Benutzerdatei")
	}
	st, _ := m.load()
	if bcrypt.CompareHashAndPassword([]byte(st.Mailboxes["info@a.de"].Hash), []byte(pw)) != nil {
		t.Fatal("Hash passt nicht zum Passwort")
	}
	if !strings.Contains(read(t, m, MapDir+"/vmailbox"), "info@a.de a.de/info/Maildir/") {
		t.Fatal("vmailbox fehlt")
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "postmap hash:"+MapDir+"/vmailbox") {
		t.Fatal("postmap nicht aufgerufen")
	}

	if err := m.SetQuota(ctx, "info@a.de", 0); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, m, UsersFile), "quota") {
		t.Fatal("Quota nicht entfernt")
	}
	if err := m.SetQuota(ctx, "info@a.de", -1); !errors.Is(err, ErrBadQuota) {
		t.Fatalf("Quota -1: %v", err)
	}
	pw2, err := m.SetPassword(ctx, "info@a.de", "neues-passwort-123")
	if err != nil || pw2 != "neues-passwort-123" {
		t.Fatal(err)
	}

	if err := m.SetAlias(ctx, "kontakt@a.de", []string{"info@a.de", "extern@gmail.com"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, m, MapDir+"/valias"), "kontakt@a.de info@a.de,extern@gmail.com") {
		t.Fatal("valias falsch")
	}
	if !strings.Contains(read(t, m, MapDir+"/vsenders"), "kontakt@a.de info@a.de") {
		t.Fatal("vsenders: Alias-Absender fehlt")
	}
	if err := m.SetAlias(ctx, "info@a.de", []string{"x@b.de"}); !errors.Is(err, ErrExists) {
		t.Fatalf("Alias auf Postfach: %v", err)
	}
	if err := m.DisableDomain(ctx, "a.de"); !errors.Is(err, ErrDomainInUse) {
		t.Fatalf("Domain in Benutzung: %v", err)
	}
	if err := m.DeleteAlias(ctx, "kontakt@a.de"); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(m.p(VMail+"/a.de/info/Maildir"), 0o700)
	if _, err := m.DeleteMailbox(ctx, "info@a.de"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "tar -czf") {
		t.Fatal("kein Archiv vor dem Löschen")
	}
	if err := m.DisableDomain(ctx, "a.de"); err != nil {
		t.Fatal(err)
	}
}

func TestRollback(t *testing.T) {
	m, f := newM(t)
	ctx := context.Background()
	f.failOn = "postfix check"
	if _, err := m.AddMailbox(ctx, "info@a.de", "", 0); err == nil {
		t.Fatal("Fehler erwartet")
	}
	f.failOn = ""
	st, _ := m.List()
	if len(st.Mailboxes) != 0 {
		t.Fatal("Zustand nicht zurückgerollt")
	}
	if strings.Contains(read(t, m, MapDir+"/vmailbox"), "info@a.de") {
		t.Fatal("Map nicht zurückgerollt")
	}
}

func TestDKIMAndDNS(t *testing.T) {
	m, _ := newM(t)
	if err := os.WriteFile(m.p("/cfg.json"), []byte(`{"hostname":"panel.a.de"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m.ConfigPath = "/cfg.json"
	ctx := context.Background()
	d, err := m.EnableDomain(ctx, "b.de")
	if err != nil {
		t.Fatal(err)
	}
	if d.DKIMPublic == "" {
		t.Fatal("kein DKIM-Schlüssel")
	}
	fi, err := os.Stat(m.p(DKIMDir + "/b.de.hserv.key"))
	if err != nil || fi.Mode().Perm()&0o007 != 0 {
		t.Fatalf("DKIM-Datei: %v %v", fi, err)
	}
	recs, err := m.DNSRecords("b.de")
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, r := range recs {
		all += r.Name + " " + r.Type + " " + r.Value + "\n"
	}
	for _, want := range []string{"MX", "v=spf1", "hserv._domainkey.b.de", "v=DKIM1", "_dmarc.b.de", "v=DMARC1"} {
		if !strings.Contains(all, want) {
			t.Errorf("DNS ohne %q:\n%s", want, all)
		}
	}
	if _, err := m.EnableDomain(ctx, "b.de"); !errors.Is(err, ErrDomainExists) {
		t.Fatalf("doppelt: %v", err)
	}
}

func TestInUse(t *testing.T) {
	m, _ := newM(t)
	if !errors.Is(m.InUse("a.de"), ErrMailEnabled) || m.InUse("b.de") != nil {
		t.Fatal("InUse falsch")
	}
}

func TestRefreshTLS(t *testing.T) {
	m, f := newM(t)
	os.WriteFile(m.p("/cfg.json"), []byte(`{"hostname":"panel.a.de"}`), 0o600)
	m.ConfigPath = "/cfg.json"
	os.MkdirAll(m.p("/etc/hserv/tls"), 0o755)
	os.WriteFile(m.p("/etc/hserv/tls/acme.crt"), []byte("NEU-CRT"), 0o644)
	os.WriteFile(m.p("/etc/hserv/tls/acme.key"), []byte("NEU-KEY"), 0o600)
	if err := m.RefreshTLS(context.Background()); err != nil {
		t.Fatal(err)
	}
	if read(t, m, MailTLSDir+"/tls.crt") != "NEU-CRT" {
		t.Fatal("Zertifikat nicht übernommen")
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "postfix reload") {
		t.Fatal("Postfix nicht neu geladen")
	}
}
