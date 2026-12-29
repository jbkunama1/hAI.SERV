package validate

import "testing"

func TestDomain(t *testing.T) {
	ok := []string{"example.de", "sub.example.de", "xn--mnchen-3ya.de", "a-b.c-d.org"}
	bad := []string{"", "localhost", "Example.de", "-a.de", "a-.de", "a..de", "a.de;rm -rf /",
		"a b.de", "../etc.de", "example.123", "a.de\n", "a_b.de"}
	for _, d := range ok {
		if err := Domain(d); err != nil {
			t.Errorf("%q sollte gültig sein: %v", d, err)
		}
	}
	for _, d := range bad {
		if Domain(d) == nil {
			t.Errorf("%q sollte ungültig sein", d)
		}
	}
}

func TestAction(t *testing.T) {
	for _, a := range []string{"ping", "domain.create", "mail.box_create"} {
		if !Action(a) {
			t.Errorf("%q sollte gültig sein", a)
		}
	}
	for _, a := range []string{"", "Ping", "domain..create", "a;b", ".x"} {
		if Action(a) {
			t.Errorf("%q sollte ungültig sein", a)
		}
	}
}
