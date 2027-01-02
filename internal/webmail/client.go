package webmail

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
)

// Client ruft die Webmail-Aktionen über den Agenten auf.
type Client struct{ Socket string }

func (c Client) call(ctx context.Context, action string) (Status, error) {
	res, err := agent.Call(ctx, c.Socket, protocol.Request{Action: action})
	if err != nil {
		return Status{}, err
	}
	if !res.OK {
		return Status{}, errors.New(res.Error)
	}
	var s Status
	if res.Result["status"] != "" {
		err = json.Unmarshal([]byte(res.Result["status"]), &s)
	}
	return s, err
}

// Status liefert den Stand.
func (c Client) Status(ctx context.Context) (Status, error) { return c.call(ctx, "webmail.status") }

// Install installiert oder aktualisiert das Webmail.
func (c Client) Install(ctx context.Context) (Status, error) { return c.call(ctx, "webmail.install") }

// Remove schaltet das Webmail ab.
func (c Client) Remove(ctx context.Context) error {
	_, err := c.call(ctx, "webmail.remove")
	return err
}

func wrap(s Status, err error) (map[string]string, error) {
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(s)
	return map[string]string{"status": string(b)}, nil
}

// Register hängt die Webmail-Aktionen an den Agenten.
func Register(s *agent.Server, m *Manager) {
	s.MustRegister("webmail.status", func(context.Context, map[string]string) (map[string]string, error) {
		return wrap(m.Status())
	})
	s.MustRegister("webmail.install", func(ctx context.Context, _ map[string]string) (map[string]string, error) {
		return wrap(m.Install(ctx))
	})
	s.MustRegister("webmail.remove", func(ctx context.Context, _ map[string]string) (map[string]string, error) {
		return wrap(Status{}, m.Remove(ctx))
	})
}
