package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/packages"
	"github.com/jbkunama1/hAI.SERV/internal/setup"
)

func runSetup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	cdir := fs.String("config-dir", config.Dir, "Konfigurationsverzeichnis")
	force := fs.Bool("force", false, "bestehende Konfiguration überschreiben")
	nonInt := fs.Bool("non-interactive", false, "ohne Rückfragen, Werte aus den Optionen")
	host := fs.String("hostname", "", "FQDN des Servers")
	email := fs.String("email", "", "E-Mail des Admins")
	admin := fs.String("admin", "admin", "Admin-Benutzername")
	pwFile := fs.String("password-file", "", "Datei mit dem Admin-Passwort (- = stdin)")
	comps := fs.String("components", "web,mail,mariadb", "Komponenten: "+strings.Join(packages.Names(), ","))
	dns := fs.String("dns", "extern", "DNS-Modus: "+strings.Join(setup.DNSModes, ","))
	acmeURL := fs.String("acme-url", "", "ACME-Verzeichnis (Standard: Let's Encrypt)")
	acmeCA := fs.String("acme-ca", "", "eigene CA für den ACME-Server (nur Tests)")
	_ = fs.Parse(args)

	if os.Geteuid() != 0 {
		fail("hserv setup muss als root laufen (sudo hserv setup)")
	}
	if _, err := os.Stat(*cdir + "/hserv.json"); err == nil && !*force {
		fail("hAI.SERV ist bereits eingerichtet. Mit --force neu einrichten.")
	}

	var a setup.Answers
	if *nonInt {
		pw, err := readPasswordFile(*pwFile)
		if err != nil {
			fail(err.Error())
		}
		c, err := packages.Parse(*comps)
		if err != nil {
			fail(err.Error())
		}
		a = setup.Answers{Hostname: *host, AdminEmail: *email, AdminUser: *admin, Password: pw, Components: c, DNSMode: *dns}
	} else {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			fail("kein Terminal – nutze --non-interactive")
		}
		def, _ := os.Hostname()
		p := &setup.Prompter{In: bufio.NewReader(os.Stdin), Out: os.Stdout, ReadPassword: func() (string, error) {
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			return string(b), err
		}}
		var err error
		if a, err = p.Interactive(def); err != nil {
			fail(err.Error())
		}
	}
	a.ACMEURL, a.ACMECA = *acmeURL, *acmeCA
	if err := a.Validate(); err != nil {
		fail(err.Error())
	}
	setup.Summary(os.Stdout, a)
	if !*nonInt {
		fmt.Print("Einrichtung starten? (J/n): ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if v := strings.ToLower(strings.TrimSpace(line)); v != "" && v != "j" && v != "ja" && v != "y" {
			fail("abgebrochen")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := setup.Apply(ctx, a, setup.Options{Socket: *socket, ConfigDir: *cdir, Group: "hserv", Out: os.Stdout}); err != nil {
		fail(err.Error())
	}
	fmt.Printf("\n✅ hAI.SERV ist eingerichtet.\n   Status:  hserv status\n   Panel:   https://%s:8443 (Login und TLS folgen im nächsten Schritt)\n", a.Hostname)
}

func readPasswordFile(path string) (string, error) {
	var r io.Reader
	switch path {
	case "":
		return "", errors.New("--password-file fehlt")
	case "-":
		r = os.Stdin
	default:
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, 2048))
	return strings.TrimRight(string(b), "\r\n"), err
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "✗", msg)
	os.Exit(1)
}
