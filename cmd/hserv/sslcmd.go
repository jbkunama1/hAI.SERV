package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/ssl"
)

func sslCmd(args []string) {
	if len(args) < 1 {
		sslUsage()
	}
	fs := flag.NewFlagSet("ssl", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	sub, rest := args[0], args[1:]
	name := ""
	if len(rest) > 0 && rest[0] != "" && rest[0][0] != '-' {
		name, rest = rest[0], rest[1:]
	}
	_ = fs.Parse(rest)
	c := ssl.Client{Socket: *socket}
	ctx, cancel := context.WithTimeout(context.Background(), agent.ActionTimeout)
	defer cancel()
	switch sub {
	case "issue":
		if name == "" {
			sslUsage()
		}
		if err := c.IssueSite(ctx, name); err != nil {
			fail(err.Error())
		}
		fmt.Printf("🔒 %s ist jetzt per HTTPS erreichbar (Verlängerung automatisch)\n", name)
	case "panel":
		end, err := c.IssuePanel(ctx)
		if err != nil {
			fail(err.Error())
		}
		fmt.Printf("🔒 Panel-Zertifikat installiert, gültig bis %s – wird ohne Neustart übernommen\n", end)
	default:
		sslUsage()
	}
}

func sslUsage() {
	fmt.Fprintln(os.Stderr, `Aufruf:
  hserv ssl issue NAME     Zertifikat für Domain oder Subdomain holen
  hserv ssl panel          Zertifikat für das Panel holen`)
	os.Exit(2)
}
