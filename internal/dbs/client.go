package dbs

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
)

// Client ruft die Datenbank-Aktionen über den Agenten auf.
type Client struct{ Socket string }

func (c Client) call(ctx context.Context, action string, p map[string]string) (map[string]string, error) {
	res, err := agent.Call(ctx, c.Socket, protocol.Request{Action: action, Params: p})
	if err != nil {
		return nil, err
	}
	if !res.OK {
		return nil, errors.New(res.Error)
	}
	return res.Result, nil
}

// List liefert alle Datenbanken.
func (c Client) List(ctx context.Context) ([]Database, error) {
	r, err := c.call(ctx, "db.list", nil)
	if err != nil {
		return nil, err
	}
	var l []Database
	return l, json.Unmarshal([]byte(r["databases"]), &l)
}

// Create legt eine Datenbank an und liefert das Passwort.
func (c Client) Create(ctx context.Context, engine, name, pw, site string) (string, error) {
	r, err := c.call(ctx, "db.create", map[string]string{"engine": engine, "name": name, "password": pw, "site": site})
	return r["password"], err
}

// SetPassword setzt ein neues Passwort und liefert es.
func (c Client) SetPassword(ctx context.Context, engine, name, pw string) (string, error) {
	r, err := c.call(ctx, "db.password", map[string]string{"engine": engine, "name": name, "password": pw})
	return r["password"], err
}

// Delete sichert und löscht eine Datenbank.
func (c Client) Delete(ctx context.Context, engine, name string) (string, error) {
	r, err := c.call(ctx, "db.delete", map[string]string{"engine": engine, "name": name})
	return r["backup"], err
}

// Register hängt die Datenbank-Aktionen an den Agenten.
func Register(s *agent.Server, m *Manager) {
	s.MustRegister("db.list", func(context.Context, map[string]string) (map[string]string, error) {
		l, err := m.List()
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(l)
		return map[string]string{"databases": string(b)}, nil
	})
	s.MustRegister("db.create", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		_, pw, err := m.Create(ctx, p["engine"], p["name"], p["password"], p["site"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"password": pw}, nil
	})
	s.MustRegister("db.password", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		pw, err := m.SetPassword(ctx, p["engine"], p["name"], p["password"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"password": pw}, nil
	})
	s.MustRegister("db.delete", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		dump, err := m.Delete(ctx, p["engine"], p["name"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"backup": dump}, nil
	})
}
