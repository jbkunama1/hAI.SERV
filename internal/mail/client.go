package mail

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
)

// Client ruft die Mail-Aktionen über den Agenten auf.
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

// EnableDomain schaltet Mail für eine Domain ein.
func (c Client) EnableDomain(ctx context.Context, d string) error {
	_, err := c.call(ctx, "mail.domain.enable", map[string]string{"domain": d})
	return err
}

// DisableDomain schaltet Mail für eine Domain aus.
func (c Client) DisableDomain(ctx context.Context, d string) error {
	_, err := c.call(ctx, "mail.domain.disable", map[string]string{"domain": d})
	return err
}

// DNS liefert die empfohlenen DNS-Einträge.
func (c Client) DNS(ctx context.Context, d string) ([]Record, error) {
	r, err := c.call(ctx, "mail.dns", map[string]string{"domain": d})
	if err != nil {
		return nil, err
	}
	var l []Record
	return l, json.Unmarshal([]byte(r["records"]), &l)
}

// List liefert den Mailzustand ohne Passwort-Hashes.
func (c Client) List(ctx context.Context) (State, error) {
	r, err := c.call(ctx, "mail.list", nil)
	if err != nil {
		return State{}, err
	}
	var s State
	return s, json.Unmarshal([]byte(r["state"]), &s)
}

// AddMailbox legt ein Postfach an und liefert das Passwort.
func (c Client) AddMailbox(ctx context.Context, addr, pw string, quota int) (string, error) {
	r, err := c.call(ctx, "mail.box.add", map[string]string{"address": addr, "password": pw, "quota": strconv.Itoa(quota)})
	return r["password"], err
}

// SetPassword setzt ein neues Postfach-Passwort.
func (c Client) SetPassword(ctx context.Context, addr, pw string) (string, error) {
	r, err := c.call(ctx, "mail.box.passwd", map[string]string{"address": addr, "password": pw})
	return r["password"], err
}

// SetQuota ändert die Quota in MB.
func (c Client) SetQuota(ctx context.Context, addr string, quota int) error {
	_, err := c.call(ctx, "mail.box.quota", map[string]string{"address": addr, "quota": strconv.Itoa(quota)})
	return err
}

// DeleteMailbox archiviert und löscht ein Postfach.
func (c Client) DeleteMailbox(ctx context.Context, addr string) (string, error) {
	r, err := c.call(ctx, "mail.box.delete", map[string]string{"address": addr})
	return r["backup"], err
}

// SetAlias legt eine Weiterleitung an oder ersetzt sie.
func (c Client) SetAlias(ctx context.Context, src string, targets []string) error {
	_, err := c.call(ctx, "mail.alias.set", map[string]string{"source": src, "targets": strings.Join(targets, ",")})
	return err
}

// DeleteAlias löscht eine Weiterleitung.
func (c Client) DeleteAlias(ctx context.Context, src string) error {
	_, err := c.call(ctx, "mail.alias.delete", map[string]string{"source": src})
	return err
}

func atoi(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, ErrBadQuota
	}
	return n, nil
}

// SplitTargets trennt eine Zielliste an Kommas, Leerzeichen und Zeilenumbrüchen.
func SplitTargets(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// Register hängt die Mail-Aktionen an den Agenten.
func Register(s *agent.Server, m *Manager) {
	ok := map[string]string{}
	s.MustRegister("mail.domain.enable", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		_, err := m.EnableDomain(ctx, p["domain"])
		return ok, err
	})
	s.MustRegister("mail.domain.disable", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		return ok, m.DisableDomain(ctx, p["domain"])
	})
	s.MustRegister("mail.dns", func(_ context.Context, p map[string]string) (map[string]string, error) {
		l, err := m.DNSRecords(p["domain"])
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(l)
		return map[string]string{"records": string(b)}, nil
	})
	s.MustRegister("mail.list", func(context.Context, map[string]string) (map[string]string, error) {
		st, err := m.List()
		if err != nil {
			return nil, err
		}
		for k, b := range st.Mailboxes {
			b.Hash = ""
			st.Mailboxes[k] = b
		}
		b, _ := json.Marshal(st)
		return map[string]string{"state": string(b)}, nil
	})
	s.MustRegister("mail.box.add", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		q, err := atoi(p["quota"])
		if err != nil {
			return nil, err
		}
		pw, err := m.AddMailbox(ctx, p["address"], p["password"], q)
		if err != nil {
			return nil, err
		}
		return map[string]string{"password": pw}, nil
	})
	s.MustRegister("mail.box.passwd", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		pw, err := m.SetPassword(ctx, p["address"], p["password"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"password": pw}, nil
	})
	s.MustRegister("mail.box.quota", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		q, err := atoi(p["quota"])
		if err != nil {
			return nil, err
		}
		return ok, m.SetQuota(ctx, p["address"], q)
	})
	s.MustRegister("mail.box.delete", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		b, err := m.DeleteMailbox(ctx, p["address"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"backup": b}, nil
	})
	s.MustRegister("mail.alias.set", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		return ok, m.SetAlias(ctx, p["source"], SplitTargets(p["targets"]))
	})
	s.MustRegister("mail.alias.delete", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		return ok, m.DeleteAlias(ctx, p["source"])
	})
}
