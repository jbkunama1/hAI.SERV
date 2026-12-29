// hserv ist Panel und Kommandozeile von hAI.SERV (läuft ohne root).
//
//	hserv serve  [-listen ADRESSE] [-socket PFAD]   Panel-Grundgerüst mit /healthz
//	hserv status [-socket PFAD]                     Agent prüfen
//	hserv setup  [--non-interactive ...]          Einrichtungsassistent (root)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
	"github.com/jbkunama1/hAI.SERV/internal/version"
)

const defaultSocket = "/run/hserv/agent.sock"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "status":
		status(os.Args[2:])
	case "setup":
		runSetup(os.Args[2:])
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Aufruf: hserv serve|setup|status|version [Optionen]")
	os.Exit(2)
}

// Handler liefert die HTTP-Routen des Panels.
func Handler(socket string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		res, err := agent.Call(ctx, socket, protocol.Request{Action: "ping"})
		out := map[string]any{"panel": "ok", "version": version.Version, "agent": "nicht erreichbar"}
		code := http.StatusServiceUnavailable
		if err == nil && res.OK {
			out["agent"], out["instance_id"], code = "ok", res.Result["instance_id"], http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(out)
	})
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'")
		next.ServeHTTP(w, r)
	})
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8442", "Adresse des Panels (TLS folgt in Sprint 2)")
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	_ = fs.Parse(args)
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	srv := &http.Server{Addr: *listen, Handler: Handler(*socket),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 16}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	log.Info("hserv gestartet", "version", version.Version, "listen", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("Panel", "err", err)
		os.Exit(1)
	}
}

func status(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "Socket des Agenten")
	_ = fs.Parse(args)
	res, err := agent.Call(context.Background(), *socket, protocol.Request{Action: "ping"})
	if err != nil || !res.OK {
		fmt.Fprintln(os.Stderr, "Agent: nicht erreichbar", err, res.Error)
		os.Exit(1)
	}
	fmt.Printf("Panel %s · Agent %s · Instanz %s\n", version.Version, res.Result["version"], res.Result["instance_id"])
}
