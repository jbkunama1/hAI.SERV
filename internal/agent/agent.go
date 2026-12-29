// Package agent ist der privilegierte Teil von hAI.SERV.
// Er führt nur fest registrierte Aktionen aus und nimmt Anfragen
// ausschließlich über einen Unix-Socket von erlaubten Benutzern an.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/protocol"
	"github.com/jbkunama1/hAI.SERV/internal/validate"
	"github.com/jbkunama1/hAI.SERV/internal/version"
)

// Handler führt eine Aktion aus. Parameter sind bereits größenbegrenzt,
// müssen aber im Handler fachlich validiert werden.
type Handler func(ctx context.Context, params map[string]string) (map[string]string, error)

// Server ist der Agent.
type Server struct {
	SocketPath string
	// AllowedUIDs sind die Benutzer, die den Agenten aufrufen dürfen (root ist immer erlaubt).
	AllowedUIDs map[uint32]bool
	InstanceID  string
	Log         *slog.Logger

	mu       sync.RWMutex
	handlers map[string]Handler
	rootOnly map[string]bool
}

// New legt einen Agenten mit den Grundaktionen an.
func New(socket, instanceID string, allowed []uint32, log *slog.Logger) *Server {
	s := &Server{SocketPath: socket, InstanceID: instanceID, AllowedUIDs: map[uint32]bool{0: true}, Log: log,
		handlers: map[string]Handler{}, rootOnly: map[string]bool{}}
	for _, u := range allowed {
		s.AllowedUIDs[u] = true
	}
	s.MustRegister("ping", func(context.Context, map[string]string) (map[string]string, error) {
		return map[string]string{"pong": "true", "version": version.Version, "instance_id": s.InstanceID}, nil
	})
	return s
}

// MustRegister registriert eine Aktion. Doppelte oder ungültige Namen sind Programmierfehler.
func (s *Server) MustRegister(action string, h Handler) {
	if !validate.Action(action) {
		panic("ungültiger Aktionsname: " + action)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.handlers[action]; dup {
		panic("Aktion doppelt registriert: " + action)
	}
	s.handlers[action] = h
}

// MustRegisterRoot registriert eine Aktion, die nur root (uid 0) aufrufen darf.
func (s *Server) MustRegisterRoot(action string, h Handler) {
	s.MustRegister(action, h)
	s.mu.Lock()
	s.rootOnly[action] = true
	s.mu.Unlock()
}

// ActionTimeout ist die längste erlaubte Laufzeit einer Aktion (z. B. Paketinstallation).
const ActionTimeout = 30 * time.Minute

// Listen öffnet den Socket mit Rechten 0660.
func (s *Server) Listen() (net.Listener, error) {
	if fi, err := os.Lstat(s.SocketPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s existiert und ist kein Socket", s.SocketPath)
		}
		_ = os.Remove(s.SocketPath)
	}
	l, err := net.Listen("unix", s.SocketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(s.SocketPath, 0o660); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Serve beantwortet Verbindungen, bis ctx endet.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(ctx, c.(*net.UnixConn))
	}
}

func (s *Server) handle(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_ = c.SetWriteDeadline(time.Now().Add(ActionTimeout))
	uid, err := peerUID(c)
	if err != nil || !s.AllowedUIDs[uid] {
		s.Log.Warn("Verbindung abgelehnt", "uid", uid, "err", err)
		_ = protocol.Write(c, protocol.Response{Error: "nicht erlaubt"})
		return
	}
	var req protocol.Request
	if err := protocol.Read(c, &req); err != nil {
		_ = protocol.Write(c, protocol.Response{Error: err.Error()})
		return
	}
	_ = protocol.Write(c, s.Dispatch(ctx, uid, req))
}

// Dispatch führt eine Anfrage aus. Unbekannte Aktionen werden abgelehnt.
func (s *Server) Dispatch(ctx context.Context, uid uint32, req protocol.Request) protocol.Response {
	s.mu.RLock()
	h, ok := s.handlers[req.Action]
	rootOnly := s.rootOnly[req.Action]
	s.mu.RUnlock()
	if ok && rootOnly && uid != 0 {
		s.Log.Warn("Aktion nur für root", "uid", uid, "action", req.Action)
		return protocol.Response{Error: "nicht erlaubt"}
	}
	if !validate.Action(req.Action) || !ok {
		s.Log.Warn("unbekannte Aktion", "uid", uid, "action", req.Action)
		return protocol.Response{Error: "unbekannte Aktion"}
	}
	actx, cancel := context.WithTimeout(ctx, ActionTimeout)
	defer cancel()
	res, err := h(actx, req.Params)
	s.Log.Info("Aktion", "uid", uid, "action", req.Action, "ok", err == nil)
	if err != nil {
		return protocol.Response{Error: err.Error()}
	}
	return protocol.Response{OK: true, Result: res}
}

// Call schickt eine Anfrage an den Agenten.
func Call(ctx context.Context, socket string, req protocol.Request) (protocol.Response, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return protocol.Response{}, err
	}
	defer c.Close()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(30 * time.Second)
	}
	_ = c.SetDeadline(dl)
	if err := protocol.Write(c, req); err != nil {
		return protocol.Response{}, err
	}
	var res protocol.Response
	return res, protocol.Read(c, &res)
}
