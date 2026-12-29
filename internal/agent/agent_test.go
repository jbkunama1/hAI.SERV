package agent

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/jbkunama1/hAI.SERV/internal/protocol"
)

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "agent.sock")
	s := New(sock, "test-id", []uint32{uint32(os.Getuid())}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	l, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx, l)
	return s, sock
}

func TestPing(t *testing.T) {
	_, sock := newTestServer(t)
	res, err := Call(context.Background(), sock, protocol.Request{Action: "ping"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Result["pong"] != "true" || res.Result["instance_id"] != "test-id" {
		t.Fatalf("unerwartete Antwort: %+v", res)
	}
}

func TestUnknownActionRejected(t *testing.T) {
	_, sock := newTestServer(t)
	for _, a := range []string{"rm", "ping; reboot", "", "PING"} {
		res, err := Call(context.Background(), sock, protocol.Request{Action: a})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK {
			t.Fatalf("Aktion %q wurde ausgeführt", a)
		}
	}
}

func TestSocketPermissions(t *testing.T) {
	s, sock := newTestServer(t)
	_ = s
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("Socket-Rechte %v, erwartet 0660", fi.Mode().Perm())
	}
}

func TestForeignUIDRejected(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	s := New(sock, "x", nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.AllowedUIDs = map[uint32]bool{} // niemand erlaubt, auch nicht root
	l, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Serve(ctx, l)
	// Der Agent darf die Verbindung sofort schließen (Fehler) oder ablehnen (!OK).
	if res, err := Call(ctx, sock, protocol.Request{Action: "ping"}); err == nil && res.OK {
		t.Fatal("nicht erlaubter Benutzer bekam Antwort")
	}
}

func TestDuplicateRegisterPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("kein panic bei doppelter Aktion")
		}
	}()
	s := New("x", "x", nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.MustRegister("ping", nil)
}

func TestRootOnlyAction(t *testing.T) {
	s := New("x", "x", nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.MustRegisterRoot("secret.do", func(context.Context, map[string]string) (map[string]string, error) {
		return map[string]string{"done": "1"}, nil
	})
	if res := s.Dispatch(context.Background(), 1000, protocol.Request{Action: "secret.do"}); res.OK {
		t.Fatal("Nicht-root durfte root-Aktion ausführen")
	}
	if res := s.Dispatch(context.Background(), 0, protocol.Request{Action: "secret.do"}); !res.OK {
		t.Fatalf("root wurde abgelehnt: %+v", res)
	}
}
