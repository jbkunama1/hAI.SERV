package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/sites"
)

func domainCmd(args []string) {
	if len(args) < 1 {
		domainUsage()
	}
	fs := flag.NewFlagSet("domain", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	subOf := fs.String("sub-of", "", "als Subdomain dieser Domain anlegen")
	www := fs.Bool("www", true, "www.<domain> mit bedienen (nur Domains)")
	cascade := fs.Bool("cascade", false, "Subdomains mit löschen")
	sub, rest := args[0], args[1:]
	name := ""
	if len(rest) > 0 && rest[0] != "" && rest[0][0] != '-' {
		name, rest = rest[0], rest[1:]
	}
	_ = fs.Parse(rest)
	c := sites.Client{Socket: *socket}
	ctx, cancel := context.WithTimeout(context.Background(), agent.ActionTimeout)
	defer cancel()

	switch sub {
	case "list":
		l, err := c.List(ctx)
		if err != nil {
			fail(err.Error())
		}
		if len(l) == 0 {
			fmt.Println("Noch keine Domains angelegt.")
			return
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "DOMAIN\tTYP\tPHP\tVERZEICHNIS\tANGELEGT")
		for _, s := range l {
			typ, n := "Domain", s.Name
			if s.Parent != "" {
				typ, n = "Subdomain", "  └ "+s.Name
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", n, typ, s.PHP, s.DocRoot, s.Created.Local().Format(time.DateOnly))
		}
		w.Flush()
	case "add":
		if name == "" {
			domainUsage()
		}
		var err error
		if *subOf != "" {
			err = c.CreateSubdomain(ctx, name, *subOf)
		} else {
			err = c.CreateDomain(ctx, name, *www)
		}
		if err != nil {
			fail(err.Error())
		}
		fmt.Printf("✓ %s angelegt\n", name)
	case "delete":
		if name == "" {
			domainUsage()
		}
		if err := c.Delete(ctx, name, *cascade); err != nil {
			fail(err.Error())
		}
		fmt.Printf("✓ %s gelöscht (Sicherung in /var/lib/hserv/trash)\n", name)
	default:
		domainUsage()
	}
}

func domainUsage() {
	fmt.Fprintln(os.Stderr, `Aufruf:
  hserv domain list
  hserv domain add NAME [--www=false]
  hserv domain add NAME --sub-of DOMAIN
  hserv domain delete NAME [--cascade]`)
	os.Exit(2)
}
