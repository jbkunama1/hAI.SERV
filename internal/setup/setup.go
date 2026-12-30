// Package setup ist der Einrichtungsassistent von hAI.SERV ("hserv setup").
package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/auth"
	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/packages"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
	"github.com/jbkunama1/hAI.SERV/internal/tlsutil"
	"github.com/jbkunama1/hAI.SERV/internal/validate"
)

// DNSModes sind die wählbaren DNS-Betriebsarten (Provider folgen in einem späteren Sprint).
var DNSModes = []string{"extern", "cloudflare", "powerdns"}

var userRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,31}$`)

// Answers sind alle Eingaben des Assistenten.
type Answers struct {
	Hostname   string
	AdminEmail string
	AdminUser  string
	Password   string
	Components []string
	DNSMode    string
	ACMEURL    string
	ACMECA     string
}

// Validate prüft alle Antworten.
func (a Answers) Validate() error {
	if err := validate.Domain(a.Hostname); err != nil {
		return fmt.Errorf("Hostname: %w (vollständiger Name nötig, z. B. server.example.de)", err)
	}
	if err := Email(a.AdminEmail); err != nil {
		return err
	}
	if !userRe.MatchString(a.AdminUser) {
		return errors.New("Admin-Name: 3–32 Zeichen, a–z, 0–9, _ oder -, beginnt mit Buchstabe")
	}
	if err := auth.CheckStrength(a.Password); err != nil {
		return err
	}
	if _, err := packages.Parse(strings.Join(a.Components, ",")); err != nil {
		return err
	}
	for _, m := range DNSModes {
		if a.DNSMode == m {
			return nil
		}
	}
	return fmt.Errorf("DNS-Modus muss einer von %s sein", strings.Join(DNSModes, ", "))
}

// Email prüft eine einfache Adresse ohne Anzeigenamen.
func Email(s string) error {
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s || addr.Name != "" {
		return errors.New("ungültige E-Mail-Adresse")
	}
	return nil
}

// Prompter fragt interaktiv nach.
type Prompter struct {
	In           *bufio.Reader
	Out          io.Writer
	ReadPassword func() (string, error)
}

func (p *Prompter) ask(q, def string, check func(string) error) (string, error) {
	for {
		if def != "" {
			fmt.Fprintf(p.Out, "%s [%s]: ", q, def)
		} else {
			fmt.Fprintf(p.Out, "%s: ", q)
		}
		line, err := p.In.ReadString('\n')
		if err != nil && line == "" {
			return "", err
		}
		v := strings.TrimSpace(line)
		if v == "" {
			v = def
		}
		if check == nil {
			return v, nil
		}
		if e := check(v); e != nil {
			fmt.Fprintln(p.Out, "  ✗", e)
			continue
		}
		return v, nil
	}
}

func (p *Prompter) yesNo(q string, def bool) (bool, error) {
	d := "j/N"
	if def {
		d = "J/n"
	}
	for {
		v, err := p.ask(q+" ("+d+")", "", nil)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(v) {
		case "":
			return def, nil
		case "j", "ja", "y", "yes":
			return true, nil
		case "n", "nein", "no":
			return false, nil
		}
	}
}

// Interactive führt durch alle Fragen.
func (p *Prompter) Interactive(defaultHost string) (Answers, error) {
	var a Answers
	var err error
	fmt.Fprint(p.Out, "\n🦈 hAI.SERV – Einrichtung\n\n")
	if a.Hostname, err = p.ask("Hostname (FQDN)", defaultHost, validate.Domain); err != nil {
		return a, err
	}
	if a.AdminEmail, err = p.ask("E-Mail des Admins (Let's Encrypt, Meldungen)", "", Email); err != nil {
		return a, err
	}
	if a.AdminUser, err = p.ask("Admin-Benutzername", "admin", func(s string) error {
		if !userRe.MatchString(s) {
			return errors.New("3–32 Zeichen, a–z, 0–9, _ oder -")
		}
		return nil
	}); err != nil {
		return a, err
	}
	for {
		fmt.Fprintf(p.Out, "Admin-Passwort (mind. %d Zeichen, wird nicht angezeigt): ", auth.MinPasswordLen)
		pw, err := p.ReadPassword()
		fmt.Fprintln(p.Out)
		if err != nil {
			return a, err
		}
		if e := auth.CheckStrength(pw); e != nil {
			fmt.Fprintln(p.Out, "  ✗", e)
			continue
		}
		fmt.Fprint(p.Out, "Passwort wiederholen: ")
		pw2, err := p.ReadPassword()
		fmt.Fprintln(p.Out)
		if err != nil {
			return a, err
		}
		if pw != pw2 {
			fmt.Fprintln(p.Out, "  ✗ Passwörter stimmen nicht überein")
			continue
		}
		a.Password = pw
		break
	}
	fmt.Fprintln(p.Out, "\nKomponenten:")
	defaults := map[string]bool{"web": true, "mail": true, "mariadb": true, "postgresql": false}
	labels := map[string]string{"web": "Webserver (nginx + PHP-FPM)", "mail": "Mailserver (Postfix, Dovecot, Rspamd)",
		"mariadb": "MariaDB", "postgresql": "PostgreSQL"}
	for _, c := range packages.Names() {
		ok, err := p.yesNo("  "+labels[c]+" installieren?", defaults[c])
		if err != nil {
			return a, err
		}
		if ok {
			a.Components = append(a.Components, c)
		}
	}
	fmt.Fprintln(p.Out, "\nDNS-Dienst (später im Panel änderbar):")
	for i, m := range DNSModes {
		fmt.Fprintf(p.Out, "  %d) %s\n", i+1, m)
	}
	v, err := p.ask("Auswahl", "1", func(s string) error {
		n, e := strconv.Atoi(s)
		if e != nil || n < 1 || n > len(DNSModes) {
			return errors.New("bitte eine Zahl aus der Liste")
		}
		return nil
	})
	if err != nil {
		return a, err
	}
	n, _ := strconv.Atoi(v)
	a.DNSMode = DNSModes[n-1]
	return a, nil
}

// Summary gibt die Zusammenfassung ohne Passwort aus.
func Summary(w io.Writer, a Answers) {
	fmt.Fprintf(w, "\nZusammenfassung\n  Hostname:    %s\n  Admin:       %s <%s>\n  Komponenten: %s\n  DNS:         %s\n\n",
		a.Hostname, a.AdminUser, a.AdminEmail, strings.Join(a.Components, ", "), a.DNSMode)
}

// Options steuern Apply.
type Options struct {
	Socket    string
	ConfigDir string
	Group     string // Gruppe des Panels, Standard "hserv"
	Out       io.Writer
}

// Apply installiert die Komponenten über den Agenten und schreibt Konfiguration und Admin-Konto.
func Apply(ctx context.Context, a Answers, o Options) error {
	if err := a.Validate(); err != nil {
		return err
	}
	res, err := agent.Call(ctx, o.Socket, protocol.Request{Action: "ping"})
	if err != nil || !res.OK {
		return fmt.Errorf("Agent nicht erreichbar (%v %s) – läuft hserv-agent?", err, res.Error)
	}
	instanceID := res.Result["instance_id"]

	fmt.Fprintln(o.Out, "📦 Installiere Pakete, das kann einige Minuten dauern …")
	ictx, cancel := context.WithTimeout(ctx, agent.ActionTimeout)
	defer cancel()
	res, err = agent.Call(ictx, o.Socket, protocol.Request{Action: "packages.install",
		Params: map[string]string{"components": strings.Join(a.Components, ","), "mailname": a.Hostname}})
	if err != nil {
		return fmt.Errorf("Paketinstallation: %w", err)
	}
	if !res.OK {
		return fmt.Errorf("Paketinstallation: %s", res.Error)
	}
	fmt.Fprintln(o.Out, "  ✓", res.Result["packages"])

	hash, err := auth.Hash(a.Password)
	if err != nil {
		return err
	}
	cfg := config.Config{Hostname: a.Hostname, AdminEmail: a.AdminEmail, Components: a.Components,
		DNSMode: a.DNSMode, PanelPort: 8443, InstanceID: instanceID, ACMEURL: a.ACMEURL, ACMECA: a.ACMECA, SetupAt: time.Now().UTC()}
	cfgPath, adminPath := o.ConfigDir+"/hserv.json", o.ConfigDir+"/admin.json"
	if err := config.WriteJSON(cfgPath, cfg, 0o640); err != nil {
		return err
	}
	if err := config.WriteJSON(adminPath, config.Admin{Username: a.AdminUser, PasswordHash: hash}, 0o640); err != nil {
		return err
	}
	if g, err := user.LookupGroup(o.Group); err == nil {
		gid, _ := strconv.Atoi(g.Gid)
		for _, p := range []string{o.ConfigDir, cfgPath, adminPath} {
			if err := os.Chown(p, 0, gid); err != nil {
				return fmt.Errorf("chown %s: %w", p, err)
			}
		}
	}
	gid := -1
	if g, err := user.LookupGroup(o.Group); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	if os.Geteuid() != 0 {
		gid = -1
	}
	if created, err := tlsutil.EnsureSelfSigned(o.ConfigDir+"/tls/panel.crt", o.ConfigDir+"/tls/panel.key", a.Hostname, gid); err != nil {
		return fmt.Errorf("TLS-Zertifikat: %w", err)
	} else if created {
		fmt.Fprintln(o.Out, "  ✓ Selbstsigniertes Zertifikat für das Panel erzeugt (Let's Encrypt folgt)")
	}
	if gid >= 0 {
		_ = os.Chown(o.ConfigDir+"/tls", 0, gid)
	}
	fmt.Fprintf(o.Out, "  ✓ Konfiguration in %s\n", o.ConfigDir)
	return nil
}
