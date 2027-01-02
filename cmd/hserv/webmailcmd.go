package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/webmail"
)

func webmailCmd(args []string) {
	if len(args) < 1 {
		webmailUsage()
	}
	fs := flag.NewFlagSet("webmail", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	_ = fs.Parse(args[1:])
	c := webmail.Client{Socket: *socket}
	ctx, cancel := context.WithTimeout(context.Background(), agent.ActionTimeout)
	defer cancel()
	switch args[0] {
	case "status":
		s, err := c.Status(ctx)
		if err != nil {
			fail(err.Error())
		}
		if !s.Installed {
			fmt.Println("Webmail ist nicht installiert (hserv webmail install).")
			return
		}
		fmt.Printf("Webmail: SnappyMail %s unter %s\n", s.Version, s.URL)
	case "install":
		s, err := c.Install(ctx)
		if err != nil {
			fail(err.Error())
		}
		fmt.Printf("✓ SnappyMail %s installiert: %s\n  Anmeldung mit E-Mail-Adresse und Postfach-Passwort.\n", s.Version, s.URL)
	case "remove":
		if err := c.Remove(ctx); err != nil {
			fail(err.Error())
		}
		fmt.Println("✓ Webmail abgeschaltet (Daten bleiben in " + webmail.DataDir + ")")
	default:
		webmailUsage()
	}
}

func webmailUsage() {
	fmt.Fprintln(os.Stderr, "Aufruf: hserv webmail status|install|remove")
	os.Exit(2)
}
