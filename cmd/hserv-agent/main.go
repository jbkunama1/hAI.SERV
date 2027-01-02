// hserv-agent ist der privilegierte Dienst von hAI.SERV (läuft als root).
//
//	hserv-agent serve [-socket PFAD] [-allow-uid UID,...] [-instance-file PFAD]
//	hserv-agent ping  [-socket PFAD]
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/admin"
	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/dbs"
	"github.com/jbkunama1/hAI.SERV/internal/instance"
	"github.com/jbkunama1/hAI.SERV/internal/mail"
	"github.com/jbkunama1/hAI.SERV/internal/packages"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
	"github.com/jbkunama1/hAI.SERV/internal/sites"
	"github.com/jbkunama1/hAI.SERV/internal/ssl"
	"github.com/jbkunama1/hAI.SERV/internal/version"
	"github.com/jbkunama1/hAI.SERV/internal/webmail"
)

const defaultSocket = "/run/hserv/agent.sock"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "ping":
		ping(os.Args[2:])
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Aufruf: hserv-agent serve|ping|version [Optionen]")
	os.Exit(2)
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Pfad des Unix-Sockets")
	allow := fs.String("allow-uid", "", "zusätzlich erlaubte Benutzer-IDs, kommagetrennt")
	adminFile := fs.String("admin-file", "/etc/hserv/admin.json", "Datei mit dem Admin-Konto")
	cfgFile := fs.String("config", "/etc/hserv/hserv.json", "Konfigurationsdatei")
	allowUser := fs.String("allow-user", "", "zusätzlich erlaubter Benutzername, z. B. hserv")
	idFile := fs.String("instance-file", "/var/lib/hserv/instance_id", "Datei mit der instance_id")
	_ = fs.Parse(args)

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	var uids []uint32
	for _, p := range strings.Split(*allow, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		u, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			log.Error("ungültige UID", "wert", p)
			os.Exit(1)
		}
		uids = append(uids, uint32(u))
	}
	if *allowUser != "" {
		u, err := user.Lookup(*allowUser)
		if err != nil {
			log.Error("Benutzer nicht gefunden", "name", *allowUser)
			os.Exit(1)
		}
		n, _ := strconv.ParseUint(u.Uid, 10, 32)
		uids = append(uids, uint32(n))
	}
	id, err := instance.LoadOrCreate(*idFile)
	if err != nil {
		log.Error("instance_id", "err", err)
		os.Exit(1)
	}
	s := agent.New(*socket, id, uids, log)
	s.MustRegister("admin.totp_enroll", func(_ context.Context, p map[string]string) (map[string]string, error) {
		if err := admin.EnrollTOTP(*adminFile, p["username"], p["secret"], p["code"], time.Now()); err != nil {
			return nil, err
		}
		return map[string]string{"enrolled": "true"}, nil
	})
	sm := &sites.Manager{StatePath: "/var/lib/hserv/sites.json", Run: packages.ExecRunner}
	sites.Register(s, sm)
	sslSvc := &ssl.Service{ConfigPath: *cfgFile, Sites: sm, Log: log, Reload: func(ctx context.Context) error {
		return sm.ReloadNginx(ctx)
	}}
	ssl.Register(s, sslSvc)
	dbs.Register(s, &dbs.Manager{StatePath: "/var/lib/hserv/databases.json", Run: packages.ExecRunner})
	mm := &mail.Manager{StatePath: "/var/lib/hserv/mail.json", ConfigPath: *cfgFile, Sites: sm, Run: packages.ExecRunner}
	sslSvc.OnPanelCert = mm.RefreshTLS
	sm.InUse = mm.InUse
	mail.Register(s, mm)
	webmail.Register(s, &webmail.Manager{ConfigPath: *cfgFile, Sites: sm, Run: packages.ExecRunner})
	s.MustRegisterRoot("packages.install", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		comps, err := packages.Parse(p["components"])
		if err != nil {
			return nil, err
		}
		pk, err := packages.Install(ctx, packages.ExecRunner, comps, p["mailname"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"packages": strings.Join(pk, " ")}, nil
	})
	l, err := s.Listen()
	if err != nil {
		log.Error("Socket", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go sslSvc.Loop(ctx, ssl.PanelGID())
	log.Info("hserv-agent gestartet", "version", version.Version, "socket", *socket, "instance_id", id)
	if err := s.Serve(ctx, l); err != nil {
		log.Error("Serve", "err", err)
		os.Exit(1)
	}
	_ = os.Remove(*socket)
}

func ping(args []string) {
	fs := flag.NewFlagSet("ping", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Pfad des Unix-Sockets")
	_ = fs.Parse(args)
	res, err := agent.Call(context.Background(), *socket, protocol.Request{Action: "ping"})
	if err != nil || !res.OK {
		fmt.Fprintln(os.Stderr, "Agent antwortet nicht:", err, res.Error)
		os.Exit(1)
	}
	fmt.Printf("pong – Agent %s, Instanz %s\n", res.Result["version"], res.Result["instance_id"])
}
