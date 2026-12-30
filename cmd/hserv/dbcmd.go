package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/dbs"
)

func dbCmd(args []string) {
	if len(args) < 1 {
		dbUsage()
	}
	fs := flag.NewFlagSet("db", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	engine := fs.String("engine", dbs.MariaDB, "mariadb oder postgresql")
	site := fs.String("site", "", "zugehörige Domain (nur zur Übersicht)")
	pwFile := fs.String("password-file", "", "Passwort aus Datei (sonst zufällig)")
	sub, rest := args[0], args[1:]
	name := ""
	if len(rest) > 0 && rest[0] != "" && rest[0][0] != '-' {
		name, rest = rest[0], rest[1:]
	}
	_ = fs.Parse(rest)
	c := dbs.Client{Socket: *socket}
	ctx, cancel := context.WithTimeout(context.Background(), agent.ActionTimeout)
	defer cancel()
	pw := ""
	if *pwFile != "" {
		var err error
		if pw, err = readPasswordFile(*pwFile); err != nil {
			fail(err.Error())
		}
	}
	switch sub {
	case "list":
		l, err := c.List(ctx)
		if err != nil {
			fail(err.Error())
		}
		if len(l) == 0 {
			fmt.Println("Noch keine Datenbanken angelegt.")
			return
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "DATENBANK\tSYSTEM\tBENUTZER\tDOMAIN\tANGELEGT")
		for _, d := range l {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", d.Name, d.Engine, d.User, d.Site, d.Created.Local().Format(time.DateOnly))
		}
		w.Flush()
	case "add":
		if name == "" {
			dbUsage()
		}
		pw, err := c.Create(ctx, *engine, name, pw, *site)
		if err != nil {
			fail(err.Error())
		}
		fmt.Printf("✓ %s-Datenbank %s angelegt\n  Benutzer: %s\n  Passwort: %s\n  Host:     localhost\n  Das Passwort wird nicht gespeichert – jetzt notieren.\n", *engine, name, name, pw)
	case "passwd":
		if name == "" {
			dbUsage()
		}
		pw, err := c.SetPassword(ctx, *engine, name, pw)
		if err != nil {
			fail(err.Error())
		}
		fmt.Printf("✓ Neues Passwort für %s: %s\n", name, pw)
	case "delete":
		if name == "" {
			dbUsage()
		}
		dump, err := c.Delete(ctx, *engine, name)
		if err != nil {
			fail(err.Error())
		}
		fmt.Printf("✓ %s gelöscht, Sicherung: %s\n", name, dump)
	default:
		dbUsage()
	}
}

func dbUsage() {
	fmt.Fprintln(os.Stderr, `Aufruf:
  hserv db list
  hserv db add NAME [--engine mariadb|postgresql] [--site DOMAIN] [--password-file DATEI]
  hserv db passwd NAME [--engine ...] [--password-file DATEI]
  hserv db delete NAME [--engine ...]`)
	os.Exit(2)
}
