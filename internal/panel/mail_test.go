package panel

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/jbkunama1/hAI.SERV/internal/mail"
	"github.com/jbkunama1/hAI.SERV/internal/webmail"
)

type fakeMail struct{ s mail.State }

func (f *fakeMail) List(context.Context) (mail.State, error) { return f.s, nil }
func (f *fakeMail) EnableDomain(_ context.Context, d string) error {
	f.s.Domains[d] = mail.Domain{Name: d}
	return nil
}
func (f *fakeMail) DisableDomain(_ context.Context, d string) error {
	delete(f.s.Domains, d)
	return nil
}
func (f *fakeMail) DNS(_ context.Context, d string) ([]mail.Record, error) {
	return []mail.Record{{Name: "_dmarc." + d, Type: "TXT", Value: "v=DMARC1; p=quarantine"}}, nil
}
func (f *fakeMail) AddMailbox(_ context.Context, a, _ string, q int) (string, error) {
	f.s.Mailboxes[a] = mail.Mailbox{Address: a, QuotaMB: q}
	return "Mail-Passwort-987654", nil
}
func (f *fakeMail) SetPassword(context.Context, string, string) (string, error) {
	return "Neu-Mail-Passwort-1", nil
}
func (f *fakeMail) SetQuota(_ context.Context, a string, q int) error {
	b := f.s.Mailboxes[a]
	b.QuotaMB = q
	f.s.Mailboxes[a] = b
	return nil
}
func (f *fakeMail) DeleteMailbox(_ context.Context, a string) (string, error) {
	delete(f.s.Mailboxes, a)
	return "/var/lib/hserv/trash/mail.tar.gz", nil
}
func (f *fakeMail) SetAlias(_ context.Context, s string, t []string) error {
	f.s.Aliases[s] = mail.Alias{Source: s, Targets: t}
	return nil
}
func (f *fakeMail) DeleteAlias(_ context.Context, s string) error {
	delete(f.s.Aliases, s)
	return nil
}

func TestMailPage(t *testing.T) {
	e := setup(t)
	f := &fakeMail{s: mail.State{Domains: map[string]mail.Domain{"example.de": {Name: "example.de"}}, Mailboxes: map[string]mail.Mailbox{}, Aliases: map[string]mail.Alias{}}}
	e.panel.Mail = f
	e.panel.Config.Components = []string{"web", "mail"}
	if _, p, _ := e.get("/mail"); p != "/login" {
		t.Fatal("ohne Login erreichbar")
	}
	login(t, e)
	_, _, body := e.get("/mail")
	if !strings.Contains(body, "v=DMARC1") {
		t.Fatal("DNS-Einträge fehlen")
	}
	tok := csrf(t, body)
	code, _, body := e.post("/mail/box/add", url.Values{"csrf": {tok}, "local": {"Info"}, "domain": {"example.de"}, "quota": {"500"}})
	if code != 200 || !strings.Contains(body, "Mail-Passwort-987654") || f.s.Mailboxes["info@example.de"].QuotaMB != 500 {
		t.Fatalf("Anlegen: %d %+v", code, f.s.Mailboxes)
	}
	if _, _, body := e.get("/mail"); strings.Contains(body, "Mail-Passwort-987654") {
		t.Fatal("Passwort wird dauerhaft angezeigt")
	}
	if code, _, _ := e.post("/mail/box/quota", url.Values{"csrf": {tok}, "address": {"info@example.de"}, "quota": {"abc"}}); code != 400 {
		t.Fatalf("falsche Quota: %d", code)
	}
	e.post("/mail/alias/set", url.Values{"csrf": {tok}, "local": {"kontakt"}, "domain": {"example.de"}, "targets": {"info@example.de, x@y.de"}})
	if a := f.s.Aliases["kontakt@example.de"]; len(a.Targets) != 2 {
		t.Fatalf("Alias: %+v", a)
	}
	if code, _, _ := e.post("/mail/box/delete", url.Values{"csrf": {tok}, "address": {"info@example.de"}, "confirm": {"falsch"}}); code != 400 || len(f.s.Mailboxes) != 1 {
		t.Fatal("Löschen ohne Bestätigung")
	}
	if code, _, _ := e.post("/mail/box/delete", url.Values{"csrf": {tok}, "address": {"info@example.de"}}); code != 400 {
		t.Fatal("Löschen ohne Bestätigungsfeld")
	}
	e.post("/mail/box/delete", url.Values{"csrf": {tok}, "address": {"info@example.de"}, "confirm": {"info@example.de"}})
	if len(f.s.Mailboxes) != 0 {
		t.Fatal("nicht gelöscht")
	}
	if code, _, _ := e.post("/mail/box/add", url.Values{"local": {"x"}, "domain": {"example.de"}}); code == 200 && len(f.s.Mailboxes) > 0 {
		t.Fatal("ohne CSRF angelegt")
	}
}

type fakeWebmail struct{ on bool }

func (f *fakeWebmail) Status(context.Context) (webmail.Status, error) {
	if !f.on {
		return webmail.Status{}, nil
	}
	return webmail.Status{Installed: true, Version: "3.3.3", URL: "https://server.example.de/"}, nil
}
func (f *fakeWebmail) Install(ctx context.Context) (webmail.Status, error) {
	f.on = true
	return f.Status(ctx)
}

func TestWebmailInstall(t *testing.T) {
	e := setup(t)
	e.panel.Mail = &fakeMail{s: mail.State{Domains: map[string]mail.Domain{}, Mailboxes: map[string]mail.Mailbox{}, Aliases: map[string]mail.Alias{}}}
	f := &fakeWebmail{}
	e.panel.Webmail = f
	e.panel.Config.Components = []string{"web", "mail"}
	login(t, e)
	_, _, body := e.get("/mail")
	if !strings.Contains(body, "SnappyMail installieren") {
		t.Fatal("Installieren-Knopf fehlt")
	}
	code, _, body := e.post("/mail/webmail/install", url.Values{"csrf": {csrf(t, body)}})
	if code != 200 || !f.on || !strings.Contains(body, `href="https://server.example.de/"`) {
		t.Fatalf("Installation: %d", code)
	}
}
