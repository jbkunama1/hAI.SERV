// Package packages ordnet hAI.SERV-Komponenten festen Debian-Paketen zu
// und installiert sie ohne Shell über apt-get.
package packages

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/jbkunama1/hAI.SERV/internal/validate"
)

// Base wird immer installiert.
var Base = []string{"ca-certificates", "curl", "nftables", "fail2ban"}

// Components sind die wählbaren Bausteine. Nur diese Paketlisten sind erlaubt.
var Components = map[string][]string{
	"web":        {"nginx", "php-fpm", "php-cli", "php-mysql", "php-pgsql", "php-curl", "php-xml", "php-mbstring", "php-zip", "php-intl"},
	"mail":       {"postfix", "postfix-pcre", "dovecot-imapd", "dovecot-pop3d", "dovecot-lmtpd", "dovecot-sieve", "dovecot-managesieved", "rspamd"},
	"mariadb":    {"mariadb-server", "mariadb-client"},
	"postgresql": {"postgresql", "postgresql-client"},
}

// Names liefert die Komponentennamen sortiert.
func Names() []string {
	n := make([]string, 0, len(Components))
	for k := range Components {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// Parse prüft eine kommagetrennte Komponentenliste und entfernt Doppelte.
func Parse(list string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, c := range strings.Split(list, ",") {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] {
			continue
		}
		if _, ok := Components[c]; !ok {
			return nil, fmt.Errorf("unbekannte Komponente %q (erlaubt: %s)", c, strings.Join(Names(), ", "))
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out, nil
}

// Resolve liefert alle Pakete für die gewählten Komponenten.
func Resolve(components []string) []string {
	pk := append([]string{}, Base...)
	for _, c := range components {
		pk = append(pk, Components[c]...)
	}
	return pk
}

// Runner führt Befehle aus; in Tests wird er ersetzt.
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// ExecRunner führt Befehle direkt (ohne Shell) aus.
func ExecRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C.UTF-8")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

// Install installiert die Komponenten. mailname wird für Postfix vorbelegt.
func Install(ctx context.Context, run Runner, components []string, mailname string) ([]string, error) {
	for _, c := range components {
		if c == "mail" {
			if err := validate.Domain(mailname); err != nil {
				return nil, fmt.Errorf("Mail braucht einen gültigen Hostnamen: %w", err)
			}
			sel := fmt.Sprintf("postfix postfix/main_mailer_type select Internet Site\npostfix postfix/mailname string %s\n", mailname)
			if out, err := run(ctx, []byte(sel), "debconf-set-selections"); err != nil {
				return nil, fmt.Errorf("debconf: %v: %s", err, tail(out))
			}
		}
	}
	if out, err := run(ctx, nil, "apt-get", "update", "-q"); err != nil {
		return nil, fmt.Errorf("apt-get update: %v: %s", err, tail(out))
	}
	pk := Resolve(components)
	args := append([]string{"install", "-y", "-q", "--no-install-recommends"}, pk...)
	if out, err := run(ctx, nil, "apt-get", args...); err != nil {
		return nil, fmt.Errorf("apt-get install: %v: %s", err, tail(out))
	}
	return pk, nil
}

func tail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 800 {
		s = "…" + s[len(s)-800:]
	}
	return s
}
