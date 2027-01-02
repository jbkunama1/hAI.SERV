package panel

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/jbkunama1/hAI.SERV/internal/mail"
	"github.com/jbkunama1/hAI.SERV/internal/webmail"
)

// Mail ist die Mail-Verwaltung (in Produktion mail.Client).
type Mail interface {
	List(ctx context.Context) (mail.State, error)
	EnableDomain(ctx context.Context, d string) error
	DisableDomain(ctx context.Context, d string) error
	DNS(ctx context.Context, d string) ([]mail.Record, error)
	AddMailbox(ctx context.Context, addr, pw string, quota int) (string, error)
	SetPassword(ctx context.Context, addr, pw string) (string, error)
	SetQuota(ctx context.Context, addr string, quota int) error
	DeleteMailbox(ctx context.Context, addr string) (string, error)
	SetAlias(ctx context.Context, src string, targets []string) error
	DeleteAlias(ctx context.Context, src string) error
}

var errConfirm = errors.New("Zum Löschen bitte die Adresse bzw. Domain genau eintippen.")

type mailDomainView struct {
	Name    string
	Records []mail.Record
}

func (s *Server) mailPage(w http.ResponseWriter, r *http.Request, ss *session, code int, msg, errMsg string, secret map[string]string) {
	installed := false
	for _, c := range s.Config.Components {
		if c == "mail" {
			installed = true
		}
	}
	var st mail.State
	if s.Mail != nil && installed {
		l, err := s.Mail.List(r.Context())
		if err != nil && errMsg == "" {
			errMsg = "Mail-Daten konnten nicht geladen werden: " + err.Error()
		}
		st = l
	}
	var doms []mailDomainView
	for _, d := range sortedNames(st.Domains) {
		recs, _ := s.Mail.DNS(r.Context(), d)
		doms = append(doms, mailDomainView{Name: d, Records: recs})
	}
	var boxes []mail.Mailbox
	for _, k := range sortedNames(st.Mailboxes) {
		boxes = append(boxes, st.Mailboxes[k])
	}
	var aliases []mail.Alias
	for _, k := range sortedNames(st.Aliases) {
		aliases = append(aliases, st.Aliases[k])
	}
	var free []string
	if s.Sites != nil {
		if l, err := s.Sites.List(r.Context()); err == nil {
			for _, x := range l {
				if _, ok := st.Domains[x.Name]; !ok && x.Parent == "" {
					free = append(free, x.Name)
				}
			}
		}
	}
	var wm webmail.Status
	if s.Webmail != nil && installed {
		wm, _ = s.Webmail.Status(r.Context())
	}
	s.render(w, "mail.html", code, page{Title: "E-Mail", CSRF: ss.CSRF, Error: errMsg,
		Data: map[string]any{"Installed": installed, "Domains": doms, "Boxes": boxes, "Aliases": aliases,
			"Free": free, "Webmail": wm, "HasWebmail": s.Webmail != nil, "Msg": msg, "Secret": secret}})
}

func sortedNames[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func (s *Server) mailGet(w http.ResponseWriter, r *http.Request, ss *session) {
	s.mailPage(w, r, ss, http.StatusOK, "", "", nil)
}

// mailDo führt eine Aktion aus und zeigt danach die Seite mit Meldung.
func (s *Server) mailDo(w http.ResponseWriter, r *http.Request, ss *session, what string, fn func() (string, map[string]string, error)) {
	msg, secret, err := fn()
	if err != nil {
		s.Log.Warn("Mail-Aktion fehlgeschlagen", "user", ss.User, "aktion", what, "err", err)
		s.mailPage(w, r, ss, http.StatusBadRequest, "", err.Error(), nil)
		return
	}
	s.Log.Info("Mail-Aktion", "user", ss.User, "aktion", what)
	s.mailPage(w, r, ss, http.StatusOK, msg, "", secret)
}

func quotaValue(r *http.Request) (int, error) {
	v := strings.TrimSpace(r.PostFormValue("quota"))
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, mail.ErrBadQuota
	}
	return n, nil
}

func (s *Server) mailEnable(w http.ResponseWriter, r *http.Request, ss *session) {
	d := r.PostFormValue("domain")
	s.mailDo(w, r, ss, "enable "+d, func() (string, map[string]string, error) {
		return "Mail für " + d + " eingeschaltet. Bitte die DNS-Einträge setzen.", nil, s.Mail.EnableDomain(r.Context(), d)
	})
}

func (s *Server) mailDisable(w http.ResponseWriter, r *http.Request, ss *session) {
	d := r.PostFormValue("domain")
	s.mailDo(w, r, ss, "disable "+d, func() (string, map[string]string, error) {
		if r.PostFormValue("confirm") != d {
			return "", nil, errConfirm
		}
		return "Mail für " + d + " ausgeschaltet.", nil, s.Mail.DisableDomain(r.Context(), d)
	})
}

func (s *Server) mailBoxAdd(w http.ResponseWriter, r *http.Request, ss *session) {
	addr := strings.ToLower(strings.TrimSpace(r.PostFormValue("local"))) + "@" + r.PostFormValue("domain")
	s.mailDo(w, r, ss, "box add "+addr, func() (string, map[string]string, error) {
		q, err := quotaValue(r)
		if err != nil {
			return "", nil, err
		}
		pw, err := s.Mail.AddMailbox(r.Context(), addr, r.PostFormValue("password"), q)
		return addr + " wurde angelegt.", map[string]string{"Address": addr, "Password": pw}, err
	})
}

func (s *Server) mailBoxPasswd(w http.ResponseWriter, r *http.Request, ss *session) {
	addr := r.PostFormValue("address")
	s.mailDo(w, r, ss, "box passwd "+addr, func() (string, map[string]string, error) {
		pw, err := s.Mail.SetPassword(r.Context(), addr, "")
		return "Neues Passwort für " + addr + " gesetzt.", map[string]string{"Address": addr, "Password": pw}, err
	})
}

func (s *Server) mailBoxQuota(w http.ResponseWriter, r *http.Request, ss *session) {
	addr := r.PostFormValue("address")
	s.mailDo(w, r, ss, "box quota "+addr, func() (string, map[string]string, error) {
		q, err := quotaValue(r)
		if err != nil {
			return "", nil, err
		}
		return "Quota für " + addr + " geändert.", nil, s.Mail.SetQuota(r.Context(), addr, q)
	})
}

func (s *Server) mailBoxDelete(w http.ResponseWriter, r *http.Request, ss *session) {
	addr := r.PostFormValue("address")
	s.mailDo(w, r, ss, "box delete "+addr, func() (string, map[string]string, error) {
		if r.PostFormValue("confirm") != addr {
			return "", nil, errConfirm
		}
		b, err := s.Mail.DeleteMailbox(r.Context(), addr)
		return addr + " gelöscht. Sicherung: " + b, nil, err
	})
}

func (s *Server) mailAliasSet(w http.ResponseWriter, r *http.Request, ss *session) {
	src := strings.ToLower(strings.TrimSpace(r.PostFormValue("local"))) + "@" + r.PostFormValue("domain")
	if r.PostFormValue("source") != "" {
		src = r.PostFormValue("source")
	}
	s.mailDo(w, r, ss, "alias set "+src, func() (string, map[string]string, error) {
		return "Weiterleitung " + src + " gespeichert.", nil, s.Mail.SetAlias(r.Context(), src, mail.SplitTargets(r.PostFormValue("targets")))
	})
}

func (s *Server) mailAliasDelete(w http.ResponseWriter, r *http.Request, ss *session) {
	src := r.PostFormValue("source")
	s.mailDo(w, r, ss, "alias delete "+src, func() (string, map[string]string, error) {
		return "Weiterleitung " + src + " gelöscht.", nil, s.Mail.DeleteAlias(r.Context(), src)
	})
}

// Webmail ist die Webmail-Verwaltung (in Produktion webmail.Client).
type Webmail interface {
	Status(ctx context.Context) (webmail.Status, error)
	Install(ctx context.Context) (webmail.Status, error)
}

func (s *Server) webmailInstall(w http.ResponseWriter, r *http.Request, ss *session) {
	s.mailDo(w, r, ss, "webmail install", func() (string, map[string]string, error) {
		st, err := s.Webmail.Install(r.Context())
		return "Webmail installiert: " + st.URL, nil, err
	})
}
