package packages

import (
	"context"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	got, err := Parse("web, mail,web,,mariadb")
	if err != nil || strings.Join(got, ",") != "mail,mariadb,web" {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"web;rm", "docker", "Web"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q sollte abgelehnt werden", bad)
		}
	}
}

func TestInstallCallsAptWithoutShell(t *testing.T) {
	var calls []string
	var stdin string
	run := func(_ context.Context, in []byte, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if in != nil {
			stdin = string(in)
		}
		return nil, nil
	}
	pk, err := Install(context.Background(), run, []string{"mail", "web"}, "mail.example.de")
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 || calls[0] != "debconf-set-selections " || !strings.HasPrefix(calls[2], "apt-get install -y") {
		t.Fatalf("Aufrufe: %q", calls)
	}
	if !strings.Contains(stdin, "mailname string mail.example.de") {
		t.Fatalf("debconf: %q", stdin)
	}
	if !strings.Contains(strings.Join(pk, " "), "postfix") || !strings.Contains(strings.Join(pk, " "), "nginx") {
		t.Fatalf("Pakete: %v", pk)
	}
}

func TestMailNeedsValidHostname(t *testing.T) {
	run := func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }
	if _, err := Install(context.Background(), run, []string{"mail"}, "x\npostfix evil"); err == nil {
		t.Fatal("ungültiger Hostname wurde akzeptiert")
	}
}
