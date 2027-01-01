package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/mail"
)

func mailCmd(args []string) {
	if len(args) < 1 {
		mailUsage()
	}
	sub := args[0]
	rest := args[1:]
	if (sub == "box" || sub == "alias") && len(rest) > 0 {
		sub, rest = sub+" "+rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("mail", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	quota := fs.Int("quota", 0, "Quota in MB (0 = unbegrenzt)")
	pwFile := fs.String("password-file", "", "Passwort aus Datei (sonst zufällig)")
	var pos []string
	for len(rest) > 0 && rest[0] != "" && rest[0][0] != '-' {
		pos, rest = append(pos, rest[0]), rest[1:]
	}
	_ = fs.Parse(rest)
	pos = append(pos, fs.Args()...)
	arg := func(i int) string {
		if len(pos) <= i {
			mailUsage()
		}
		return pos[i]
	}
	pw := ""
	if *pwFile != "" {
		var err error
		if pw, err = readPasswordFile(*pwFile); err != nil {
			fail(err.Error())
		}
	}
	c := mail.Client{Socket: *socket}
	ctx, cancel := context.WithTimeout(context.Background(), agent.ActionTimeout)
	defer cancel()
	must := func(err error) {
		if err != nil {
			fail(err.Error())
		}
	}
	switch sub {
	case "enable":
		must(c.EnableDomain(ctx, arg(0)))
		fmt.Printf("✓ Mail für %s eingeschaltet. DNS-Einträge: hserv mail dns %s\n", arg(0), arg(0))
	case "disable":
		must(c.DisableDomain(ctx, arg(0)))
		fmt.Printf("✓ Mail für %s ausgeschaltet\n", arg(0))
	case "dns":
		l, err := c.DNS(ctx, arg(0))
		must(err)
		for _, r := range l {
			fmt.Printf("%s\t%s\t%s\n", r.Name, r.Type, r.Value)
		}
	case "list", "box list", "alias list":
		s, err := c.List(ctx)
		must(err)
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		if sub != "alias list" {
			fmt.Fprintln(w, "POSTFACH\tQUOTA")
			for _, k := range sortedKeys(s.Mailboxes) {
				q := "unbegrenzt"
				if b := s.Mailboxes[k]; b.QuotaMB > 0 {
					q = fmt.Sprintf("%d MB", b.QuotaMB)
				}
				fmt.Fprintf(w, "%s\t%s\n", k, q)
			}
		}
		if sub != "box list" {
			fmt.Fprintln(w, "WEITERLEITUNG\tZIELE")
			for _, k := range sortedKeys(s.Aliases) {
				fmt.Fprintf(w, "%s\t%s\n", k, strings.Join(s.Aliases[k].Targets, ", "))
			}
		}
		if sub == "list" {
			fmt.Fprintln(w, "MAILDOMAIN\t")
			for _, k := range sortedKeys(s.Domains) {
				fmt.Fprintf(w, "%s\t\n", k)
			}
		}
		w.Flush()
	case "box add":
		p, err := c.AddMailbox(ctx, arg(0), pw, *quota)
		must(err)
		fmt.Printf("✓ Postfach %s angelegt\n  Passwort: %s\n  Das Passwort wird nur als Hash gespeichert – jetzt notieren.\n", arg(0), p)
	case "box passwd":
		p, err := c.SetPassword(ctx, arg(0), pw)
		must(err)
		fmt.Printf("✓ Neues Passwort für %s: %s\n", arg(0), p)
	case "box quota":
		must(c.SetQuota(ctx, arg(0), *quota))
		fmt.Printf("✓ Quota für %s: %d MB\n", arg(0), *quota)
	case "box delete":
		b, err := c.DeleteMailbox(ctx, arg(0))
		must(err)
		fmt.Printf("✓ %s gelöscht, Sicherung: %s\n", arg(0), b)
	case "alias set":
		must(c.SetAlias(ctx, arg(0), pos[1:]))
		fmt.Printf("✓ Weiterleitung %s gesetzt\n", arg(0))
	case "alias delete":
		must(c.DeleteAlias(ctx, arg(0)))
		fmt.Printf("✓ Weiterleitung %s gelöscht\n", arg(0))
	default:
		mailUsage()
	}
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func mailUsage() {
	fmt.Fprintln(os.Stderr, `Aufruf:
  hserv mail list
  hserv mail enable|disable|dns DOMAIN
  hserv mail box list
  hserv mail box add ADRESSE [--quota MB] [--password-file DATEI]
  hserv mail box passwd ADRESSE [--password-file DATEI]
  hserv mail box quota ADRESSE --quota MB
  hserv mail box delete ADRESSE
  hserv mail alias list
  hserv mail alias set QUELLE ZIEL [ZIEL ...]
  hserv mail alias delete QUELLE`)
	os.Exit(2)
}
