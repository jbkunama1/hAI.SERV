package sites

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
)

// Client spricht über den Agenten mit dem Manager (Panel und CLI laufen ohne root).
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

// List liefert alle Sites.
func (c Client) List(ctx context.Context) ([]Site, error) {
	r, err := c.call(ctx, "domain.list", nil)
	if err != nil {
		return nil, err
	}
	var l []Site
	return l, json.Unmarshal([]byte(r["sites"]), &l)
}

// CreateDomain legt eine Domain an.
func (c Client) CreateDomain(ctx context.Context, name string, www bool) error {
	_, err := c.call(ctx, "domain.create", map[string]string{"name": name, "www": strconv.FormatBool(www)})
	return err
}

// CreateSubdomain legt eine Subdomain an.
func (c Client) CreateSubdomain(ctx context.Context, name, parent string) error {
	_, err := c.call(ctx, "subdomain.create", map[string]string{"name": name, "parent": parent})
	return err
}

// Delete löscht eine Domain oder Subdomain.
func (c Client) Delete(ctx context.Context, name string, cascade bool) error {
	_, err := c.call(ctx, "domain.delete", map[string]string{"name": name, "cascade": strconv.FormatBool(cascade)})
	return err
}

// Register hängt die Domain-Aktionen an den Agenten.
func Register(s *agent.Server, m *Manager) {
	s.MustRegister("domain.list", func(context.Context, map[string]string) (map[string]string, error) {
		l, err := m.List()
		if err != nil {
			return nil, err
		}
		return map[string]string{"sites": MarshalList(l)}, nil
	})
	s.MustRegister("domain.create", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		site, err := m.CreateDomain(ctx, p["name"], p["www"] == "true")
		if err != nil {
			return nil, err
		}
		return map[string]string{"name": site.Name, "user": site.User, "docroot": site.DocRoot}, nil
	})
	s.MustRegister("subdomain.create", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		site, err := m.CreateSubdomain(ctx, p["name"], p["parent"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"name": site.Name, "docroot": site.DocRoot}, nil
	})
	s.MustRegister("domain.delete", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		removed, err := m.Delete(ctx, p["name"], p["cascade"] == "true")
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(removed)
		return map[string]string{"removed": string(b)}, nil
	})
}
