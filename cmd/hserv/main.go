// hserv ist Panel und Kommandozeile von hAI.SERV (läuft ohne root).
//
//	hserv serve  [-listen ADRESSE] [-config-dir PFAD]   Panel mit TLS, Login und 2FA
//	hserv setup  [--non-interactive ...]                 Einrichtungsassistent (root)
//	hserv status                                         Agent prüfen
//	hserv domain list|add|delete ...                     Domains und Subdomains
//	hserv ssl issue NAME | panel                         Zertifikate von Let's Encrypt
//	hserv db list|add|passwd|delete ...                 Datenbanken
//	hserv mail list|enable|box ...|alias ...          Mailserver
//	hserv webmail status|install|remove             Webmail (SnappyMail)
//	hserv admin reset-2fa                                Zwei-Faktor-Anmeldung zurücksetzen (root)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/admin"
	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/dbs"
	"github.com/jbkunama1/hAI.SERV/internal/mail"
	"github.com/jbkunama1/hAI.SERV/internal/panel"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
	"github.com/jbkunama1/hAI.SERV/internal/sites"
	"github.com/jbkunama1/hAI.SERV/internal/ssl"
	"github.com/jbkunama1/hAI.SERV/internal/tlsutil"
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
	case "setup":
		runSetup(os.Args[2:])
	case "status":
		status(os.Args[2:])
	case "domain":
		domainCmd(os.Args[2:])
	case "ssl":
		sslCmd(os.Args[2:])
	case "db":
		dbCmd(os.Args[2:])
	case "mail":
		mailCmd(os.Args[2:])
	case "webmail":
		webmailCmd(os.Args[2:])
	case "admin":
		adminCmd(os.Args[2:])
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Aufruf: hserv serve|setup|status|domain|ssl|db|mail|webmail|admin|version [Optionen]")
	os.Exit(2)
}

func agentPing(socket string) func(context.Context) (map[string]string, error) {
	return func(ctx context.Context) (map[string]string, error) {
		res, err := agent.Call(ctx, socket, protocol.Request{Action: "ping"})
		if err != nil {
			return nil, err
		}
		if !res.OK {
			return nil, errors.New(res.Error)
		}
		return res.Result, nil
	}
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", ":8443", "Adresse des Panels (HTTPS)")
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	cdir := fs.String("config-dir", config.Dir, "Konfigurationsverzeichnis")
	_ = fs.Parse(args)
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	var cfg config.Config
	if err := config.ReadJSON(*cdir+"/hserv.json", &cfg); err != nil {
		log.Error("Konfiguration fehlt – zuerst 'sudo hserv setup' ausführen", "err", err)
		os.Exit(1)
	}
	tlsCfg, err := (&tlsutil.Reloading{Primary: *cdir + "/tls/acme.crt", PrimaryKey: *cdir + "/tls/acme.key",
		Fallback: *cdir + "/tls/panel.crt", FallbackKey: *cdir + "/tls/panel.key"}).Config()
	if err != nil {
		log.Error("TLS-Zertifikat", "err", err)
		os.Exit(1)
	}
	p := panel.New(panel.Server{
		Config: cfg, AdminPath: *cdir + "/admin.json", Log: log,
		AgentStatus: agentPing(*socket),
		Sites:       sites.Client{Socket: *socket},
		SSL:         ssl.Client{Socket: *socket},
		DBs:         dbs.Client{Socket: *socket},
		Mail:        mail.Client{Socket: *socket},
		Webmail:     webmail.Client{Socket: *socket},
		Enroll: func(ctx context.Context, user, secret, code string) error {
			res, err := agent.Call(ctx, *socket, protocol.Request{Action: "admin.totp_enroll",
				Params: map[string]string{"username": user, "secret": secret, "code": code}})
			if err != nil {
				return err
			}
			if !res.OK {
				return errors.New(res.Error)
			}
			return nil
		},
	})
	srv := &http.Server{Addr: *listen, Handler: p.Handler(), TLSConfig: tlsCfg,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 16}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	log.Info("hserv gestartet", "version", version.Version, "listen", *listen, "hostname", cfg.Hostname)
	if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("Panel", "err", err)
		os.Exit(1)
	}
}

func status(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	_ = fs.Parse(args)
	res, err := agentPing(*socket)(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "Agent: nicht erreichbar –", err)
		os.Exit(1)
	}
	fmt.Printf("Panel %s · Agent %s · Instanz %s\n", version.Version, res["version"], res["instance_id"])
}

func adminCmd(args []string) {
	if len(args) < 1 || args[0] != "reset-2fa" {
		fmt.Fprintln(os.Stderr, "Aufruf: hserv admin reset-2fa [-config-dir PFAD]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("reset-2fa", flag.ExitOnError)
	cdir := fs.String("config-dir", config.Dir, "Konfigurationsverzeichnis")
	_ = fs.Parse(args[1:])
	if os.Geteuid() != 0 {
		fail("nur als root möglich")
	}
	if err := admin.ResetTOTP(*cdir + "/admin.json"); err != nil {
		fail(err.Error())
	}
	fmt.Println("✓ Zwei-Faktor-Anmeldung zurückgesetzt. Beim nächsten Login wird sie neu eingerichtet.")
}
