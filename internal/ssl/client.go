package ssl

import (
	"context"
	"errors"
	"os/user"
	"strconv"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/agent"
	"github.com/jbkunama1/hAI.SERV/internal/protocol"
)

// Client ruft die SSL-Aktionen über den Agenten auf.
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

// IssueSite holt ein Zertifikat für eine Domain oder Subdomain.
func (c Client) IssueSite(ctx context.Context, name string) error {
	_, err := c.call(ctx, "ssl.issue", map[string]string{"name": name})
	return err
}

// IssuePanel holt ein Zertifikat für das Panel.
func (c Client) IssuePanel(ctx context.Context) (string, error) {
	r, err := c.call(ctx, "ssl.panel", nil)
	return r["not_after"], err
}

// PanelGID liefert die Gruppe hserv (oder -1).
func PanelGID() int {
	g, err := user.LookupGroup("hserv")
	if err != nil {
		return -1
	}
	n, _ := strconv.Atoi(g.Gid)
	return n
}

// Register hängt die SSL-Aktionen an den Agenten.
func Register(s *agent.Server, svc *Service) {
	s.MustRegister("ssl.issue", func(ctx context.Context, p map[string]string) (map[string]string, error) {
		end, err := svc.IssueSite(ctx, p["name"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"not_after": end.Format(time.RFC3339)}, nil
	})
	s.MustRegister("ssl.panel", func(ctx context.Context, _ map[string]string) (map[string]string, error) {
		end, err := svc.IssuePanel(ctx, PanelGID())
		if err != nil {
			return nil, err
		}
		return map[string]string{"not_after": end.Format(time.RFC3339)}, nil
	})
}
