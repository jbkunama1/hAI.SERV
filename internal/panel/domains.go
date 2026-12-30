package panel

import (
	"context"
	"net/http"
	"strings"

	"github.com/jbkunama1/hAI.SERV/internal/sites"
)

// Sites ist die Domain-Verwaltung (in Produktion sites.Client über den Agenten).
type Sites interface {
	List(ctx context.Context) ([]sites.Site, error)
	CreateDomain(ctx context.Context, name string, www bool) error
	CreateSubdomain(ctx context.Context, name, parent string) error
	Delete(ctx context.Context, name string, cascade bool) error
}

// SSL holt Zertifikate (in Produktion ssl.Client über den Agenten).
type SSL interface {
	IssueSite(ctx context.Context, name string) error
}

func (s *Server) domainsPage(w http.ResponseWriter, r *http.Request, ss *session, code int, msg, errMsg string) {
	var list []sites.Site
	var parents []string
	if s.Sites != nil {
		l, err := s.Sites.List(r.Context())
		if err != nil && errMsg == "" {
			errMsg = "Domains konnten nicht geladen werden: " + err.Error()
		}
		list = l
		for _, x := range l {
			if x.Parent == "" {
				parents = append(parents, x.Name)
			}
		}
	}
	s.render(w, "domains.html", code, page{Title: "Domains", CSRF: ss.CSRF, Error: errMsg,
		Data: map[string]any{"Sites": list, "Parents": parents, "Msg": msg}})
}

func (s *Server) domainsGet(w http.ResponseWriter, r *http.Request, ss *session) {
	s.domainsPage(w, r, ss, http.StatusOK, "", "")
}

func (s *Server) domainsAdd(w http.ResponseWriter, r *http.Request, ss *session) {
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("name")))
	var err error
	if parent := r.PostFormValue("parent"); parent != "" {
		if !strings.Contains(name, ".") {
			name = name + "." + parent // nur der Vorsatz wurde eingegeben, z. B. "blog"
		}
		err = s.Sites.CreateSubdomain(r.Context(), name, parent)
	} else {
		err = s.Sites.CreateDomain(r.Context(), name, r.PostFormValue("www") == "on")
	}
	if err != nil {
		s.Log.Warn("Domain anlegen fehlgeschlagen", "user", ss.User, "name", name, "err", err)
		s.domainsPage(w, r, ss, http.StatusBadRequest, "", err.Error())
		return
	}
	s.Log.Info("Domain angelegt", "user", ss.User, "name", name)
	s.domainsPage(w, r, ss, http.StatusOK, name+" wurde angelegt.", "")
}

func (s *Server) domainsSSL(w http.ResponseWriter, r *http.Request, ss *session) {
	name := r.PostFormValue("name")
	if s.SSL == nil {
		s.domainsPage(w, r, ss, http.StatusServiceUnavailable, "", "SSL ist nicht verfügbar.")
		return
	}
	if err := s.SSL.IssueSite(r.Context(), name); err != nil {
		s.Log.Warn("SSL fehlgeschlagen", "user", ss.User, "name", name, "err", err)
		s.domainsPage(w, r, ss, http.StatusBadRequest, "", "Zertifikat für "+name+" fehlgeschlagen: "+err.Error())
		return
	}
	s.Log.Info("SSL aktiviert", "user", ss.User, "name", name)
	s.domainsPage(w, r, ss, http.StatusOK, "🔒 "+name+" ist jetzt per HTTPS erreichbar.", "")
}

func (s *Server) domainsDelete(w http.ResponseWriter, r *http.Request, ss *session) {
	name := r.PostFormValue("name")
	if r.PostFormValue("confirm") != name {
		s.domainsPage(w, r, ss, http.StatusBadRequest, "", "Zum Löschen bitte den Namen genau eintippen.")
		return
	}
	if err := s.Sites.Delete(r.Context(), name, r.PostFormValue("cascade") == "on"); err != nil {
		s.Log.Warn("Domain löschen fehlgeschlagen", "user", ss.User, "name", name, "err", err)
		s.domainsPage(w, r, ss, http.StatusBadRequest, "", err.Error())
		return
	}
	s.Log.Info("Domain gelöscht", "user", ss.User, "name", name)
	s.domainsPage(w, r, ss, http.StatusOK, name+" wurde gelöscht. Die Dateien liegen als Sicherung in /var/lib/hserv/trash.", "")
}
