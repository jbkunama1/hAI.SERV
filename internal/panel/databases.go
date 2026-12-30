package panel

import (
	"context"
	"net/http"
	"strings"

	"github.com/jbkunama1/hAI.SERV/internal/dbs"
)

// Databases ist die Datenbank-Verwaltung (in Produktion dbs.Client).
type Databases interface {
	List(ctx context.Context) ([]dbs.Database, error)
	Create(ctx context.Context, engine, name, pw, site string) (string, error)
	SetPassword(ctx context.Context, engine, name, pw string) (string, error)
	Delete(ctx context.Context, engine, name string) (string, error)
}

func (s *Server) dbPage(w http.ResponseWriter, r *http.Request, ss *session, code int, msg, errMsg string, secret map[string]string) {
	var list []dbs.Database
	if s.DBs != nil {
		l, err := s.DBs.List(r.Context())
		if err != nil && errMsg == "" {
			errMsg = "Datenbanken konnten nicht geladen werden: " + err.Error()
		}
		list = l
	}
	var siteNames []string
	if s.Sites != nil {
		if l, err := s.Sites.List(r.Context()); err == nil {
			for _, x := range l {
				siteNames = append(siteNames, x.Name)
			}
		}
	}
	engines := []string{}
	for _, c := range s.Config.Components {
		if c == dbs.MariaDB || c == dbs.PostgreSQL {
			engines = append(engines, c)
		}
	}
	s.render(w, "databases.html", code, page{Title: "Datenbanken", CSRF: ss.CSRF, Error: errMsg,
		Data: map[string]any{"DBs": list, "Msg": msg, "Secret": secret, "Engines": engines, "Sites": siteNames}})
}

func (s *Server) dbGet(w http.ResponseWriter, r *http.Request, ss *session) {
	s.dbPage(w, r, ss, http.StatusOK, "", "", nil)
}

func (s *Server) dbAdd(w http.ResponseWriter, r *http.Request, ss *session) {
	engine, name := r.PostFormValue("engine"), strings.TrimSpace(r.PostFormValue("name"))
	pw, err := s.DBs.Create(r.Context(), engine, name, r.PostFormValue("password"), r.PostFormValue("site"))
	if err != nil {
		s.Log.Warn("DB anlegen fehlgeschlagen", "user", ss.User, "name", name, "err", err)
		s.dbPage(w, r, ss, http.StatusBadRequest, "", err.Error(), nil)
		return
	}
	s.Log.Info("DB angelegt", "user", ss.User, "engine", engine, "name", name)
	s.dbPage(w, r, ss, http.StatusOK, name+" wurde angelegt.", "", map[string]string{"Name": name, "User": name, "Password": pw, "Engine": engine})
}

func (s *Server) dbPassword(w http.ResponseWriter, r *http.Request, ss *session) {
	engine, name := r.PostFormValue("engine"), r.PostFormValue("name")
	pw, err := s.DBs.SetPassword(r.Context(), engine, name, "")
	if err != nil {
		s.dbPage(w, r, ss, http.StatusBadRequest, "", err.Error(), nil)
		return
	}
	s.Log.Info("DB-Passwort neu", "user", ss.User, "engine", engine, "name", name)
	s.dbPage(w, r, ss, http.StatusOK, "Neues Passwort für "+name+" gesetzt.", "", map[string]string{"Name": name, "User": name, "Password": pw, "Engine": engine})
}

func (s *Server) dbDelete(w http.ResponseWriter, r *http.Request, ss *session) {
	engine, name := r.PostFormValue("engine"), r.PostFormValue("name")
	if r.PostFormValue("confirm") != name {
		s.dbPage(w, r, ss, http.StatusBadRequest, "", "Zum Löschen bitte den Namen genau eintippen.", nil)
		return
	}
	dump, err := s.DBs.Delete(r.Context(), engine, name)
	if err != nil {
		s.dbPage(w, r, ss, http.StatusBadRequest, "", err.Error(), nil)
		return
	}
	s.Log.Info("DB gelöscht", "user", ss.User, "engine", engine, "name", name)
	s.dbPage(w, r, ss, http.StatusOK, name+" wurde gelöscht. Sicherung: "+dump, "", nil)
}
