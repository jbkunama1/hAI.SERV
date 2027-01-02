// Package panel ist die Weboberfläche von hAI.SERV mit Login und Zwei-Faktor-Anmeldung.
package panel

import (
	"context"
	"crypto/subtle"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/admin"
	"github.com/jbkunama1/hAI.SERV/internal/auth"
	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/totp"
	"github.com/jbkunama1/hAI.SERV/internal/version"
)

//go:embed templates/*.html
var tplFS embed.FS

//go:embed static
var staticFS embed.FS

// CookieName nutzt das __Host-Präfix: nur über HTTPS, ohne Domain, Pfad "/".
const CookieName = "__Host-hserv_session"

// dummyHash wird bei unbekannten Benutzern geprüft, damit die Antwortzeit gleich bleibt.
var dummyHash, _ = auth.Hash("hAI.SERV-dummy-password")

// Server ist das Panel.
type Server struct {
	Config    config.Config
	AdminPath string
	// Enroll speichert das TOTP-Geheimnis (in Produktion über den Agenten).
	Enroll func(ctx context.Context, user, secret, code string) error
	// AgentStatus fragt den Agenten ab.
	AgentStatus func(ctx context.Context) (map[string]string, error)
	// Sites verwaltet Domains und Subdomains.
	Sites Sites
	// SSL holt Zertifikate.
	SSL SSL
	// DBs verwaltet Datenbanken.
	DBs Databases
	// Mail verwaltet Maildomains, Postfächer und Weiterleitungen.
	Mail Mail
	// Webmail installiert SnappyMail.
	Webmail Webmail
	Log     *slog.Logger
	Now     func() time.Time

	tpl      *template.Template
	sessions *sessionStore
	limit    *limiter
}

// New baut das Panel.
func New(s Server) *Server {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	s.tpl = template.Must(template.ParseFS(tplFS, "templates/*.html"))
	s.sessions = newSessionStore(s.Now)
	s.limit = newLimiter(s.Now)
	return &s
}

// Handler liefert alle Routen.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	st, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(st)))
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.loginPost)
	mux.HandleFunc("GET /2fa", s.need(stagePassword, s.totpForm))
	mux.HandleFunc("POST /2fa", s.need(stagePassword, s.totpPost))
	mux.HandleFunc("GET /2fa/setup", s.need(stageEnroll, s.enrollForm))
	mux.HandleFunc("POST /2fa/setup", s.need(stageEnroll, s.enrollPost))
	mux.HandleFunc("POST /logout", s.need(stageAuth, s.logout))
	mux.HandleFunc("GET /domains", s.need(stageAuth, s.domainsGet))
	mux.HandleFunc("POST /domains/add", s.need(stageAuth, s.domainsAdd))
	mux.HandleFunc("POST /domains/ssl", s.need(stageAuth, s.domainsSSL))
	mux.HandleFunc("POST /domains/delete", s.need(stageAuth, s.domainsDelete))
	mux.HandleFunc("GET /databases", s.need(stageAuth, s.dbGet))
	mux.HandleFunc("POST /databases/add", s.need(stageAuth, s.dbAdd))
	mux.HandleFunc("POST /databases/password", s.need(stageAuth, s.dbPassword))
	mux.HandleFunc("POST /databases/delete", s.need(stageAuth, s.dbDelete))
	mux.HandleFunc("GET /mail", s.need(stageAuth, s.mailGet))
	mux.HandleFunc("POST /mail/enable", s.need(stageAuth, s.mailEnable))
	mux.HandleFunc("POST /mail/disable", s.need(stageAuth, s.mailDisable))
	mux.HandleFunc("POST /mail/box/add", s.need(stageAuth, s.mailBoxAdd))
	mux.HandleFunc("POST /mail/box/passwd", s.need(stageAuth, s.mailBoxPasswd))
	mux.HandleFunc("POST /mail/box/quota", s.need(stageAuth, s.mailBoxQuota))
	mux.HandleFunc("POST /mail/box/delete", s.need(stageAuth, s.mailBoxDelete))
	mux.HandleFunc("POST /mail/alias/set", s.need(stageAuth, s.mailAliasSet))
	mux.HandleFunc("POST /mail/alias/delete", s.need(stageAuth, s.mailAliasDelete))
	mux.HandleFunc("POST /mail/webmail/install", s.need(stageAuth, s.webmailInstall))
	mux.HandleFunc("GET /{$}", s.need(stageAuth, s.dashboard))
	mux.HandleFunc("GET /healthz", s.healthz)
	return securityHeaders(s.checkOrigin(mux))
}

func (s *Server) current(r *http.Request) *session {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return nil
	}
	return s.sessions.get(c.Value)
}

// need verlangt eine Sitzung in der passenden Stufe und bei POST ein gültiges CSRF-Token.
func (s *Server) need(stage string, h func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ss := s.current(r)
		if ss == nil || ss.Stage != stage {
			if ss != nil && ss.Stage == stageAuth {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(ss.CSRF)) != 1 {
				http.Error(w, "CSRF-Token fehlt oder ist falsch", http.StatusForbidden)
				return
			}
		}
		h(w, r, ss)
	}
}

// checkOrigin lehnt POST-Anfragen von fremden Seiten ab.
func (s *Server) checkOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Host != r.Host {
					http.Error(w, "fremde Herkunft", http.StatusForbidden)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) setCookie(w http.ResponseWriter, ss *session) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: ss.ID, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

type page struct {
	Title    string
	Error    string
	CSRF     string
	Hostname string
	Version  string
	Data     map[string]any
}

func (s *Server) render(w http.ResponseWriter, name string, code int, p page) {
	p.Hostname, p.Version = s.Config.Hostname, version.Version
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := s.tpl.ExecuteTemplate(w, name, p); err != nil {
		s.Log.Error("Template", "name", name, "err", err)
	}
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if ss := s.current(r); ss != nil && ss.Stage == stageAuth {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "login.html", http.StatusOK, page{Title: "Anmelden"})
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	user := strings.TrimSpace(r.PostFormValue("username"))
	pw := r.PostFormValue("password")
	ip := clientIP(r)
	keys := []string{"ip:" + ip, "user:" + user}
	if s.limit.blocked(keys...) {
		s.Log.Warn("Login gesperrt", "ip", ip, "user", user)
		s.render(w, "login.html", http.StatusTooManyRequests, page{Title: "Anmelden",
			Error: "Zu viele Fehlversuche. Bitte in 15 Minuten erneut versuchen."})
		return
	}
	a, err := admin.Load(s.AdminPath)
	hash := dummyHash
	known := err == nil && subtle.ConstantTimeCompare([]byte(user), []byte(a.Username)) == 1
	if known {
		hash = a.PasswordHash
	}
	ok, _ := auth.Verify(pw, hash)
	if !known || !ok {
		s.limit.fail(keys...)
		s.Log.Warn("Login fehlgeschlagen", "ip", ip, "user", user)
		s.render(w, "login.html", http.StatusUnauthorized, page{Title: "Anmelden", Error: "Benutzername oder Passwort ist falsch."})
		return
	}
	stage := stagePassword
	if !a.TOTPEnrolled {
		stage = stageEnroll
	}
	ss := s.sessions.create(a.Username, stage)
	s.setCookie(w, ss)
	s.Log.Info("Passwort korrekt", "ip", ip, "user", user, "next", stage)
	if stage == stageEnroll {
		http.Redirect(w, r, "/2fa/setup", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/2fa", http.StatusSeeOther)
}

func (s *Server) totpForm(w http.ResponseWriter, r *http.Request, ss *session) {
	s.render(w, "totp.html", http.StatusOK, page{Title: "Bestätigungscode", CSRF: ss.CSRF})
}

func (s *Server) totpPost(w http.ResponseWriter, r *http.Request, ss *session) {
	ip := clientIP(r)
	keys := []string{"ip:" + ip, "user:" + ss.User}
	if s.limit.blocked(keys...) {
		s.sessions.delete(ss.ID)
		s.clearCookie(w)
		s.render(w, "login.html", http.StatusTooManyRequests, page{Title: "Anmelden",
			Error: "Zu viele Fehlversuche. Bitte in 15 Minuten erneut versuchen."})
		return
	}
	a, err := admin.Load(s.AdminPath)
	if err != nil || a.Username != ss.User || !a.TOTPEnrolled {
		http.Error(w, "Konto nicht verfügbar", http.StatusInternalServerError)
		return
	}
	c, ok := totp.Verify(a.TOTPSecret, r.PostFormValue("code"), s.Now())
	if !ok || !s.sessions.useCounter(ss.User, c) {
		s.limit.fail(keys...)
		s.Log.Warn("2FA-Code falsch", "ip", ip, "user", ss.User)
		s.render(w, "totp.html", http.StatusUnauthorized, page{Title: "Bestätigungscode", CSRF: ss.CSRF, Error: "Der Code ist falsch oder schon benutzt."})
		return
	}
	s.limit.reset(keys...)
	s.setCookie(w, s.sessions.upgrade(ss, stageAuth))
	s.Log.Info("Login erfolgreich", "ip", ip, "user", ss.User)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) enrollForm(w http.ResponseWriter, r *http.Request, ss *session) {
	if ss.PendingSecret == "" {
		sec, err := totp.NewSecret()
		if err != nil {
			http.Error(w, "Fehler", http.StatusInternalServerError)
			return
		}
		ss.PendingSecret = sec
	}
	s.render(w, "enroll.html", http.StatusOK, page{Title: "Zwei-Faktor-Anmeldung einrichten", CSRF: ss.CSRF,
		Data: map[string]any{"Secret": groupSecret(ss.PendingSecret), "URI": totp.URI("hAI.SERV "+s.Config.Hostname, ss.User, ss.PendingSecret)}})
}

func groupSecret(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (s *Server) enrollPost(w http.ResponseWriter, r *http.Request, ss *session) {
	if ss.PendingSecret == "" {
		http.Redirect(w, r, "/2fa/setup", http.StatusSeeOther)
		return
	}
	code := r.PostFormValue("code")
	c, ok := totp.Verify(ss.PendingSecret, code, s.Now())
	if ok {
		if err := s.Enroll(r.Context(), ss.User, ss.PendingSecret, code); err != nil {
			s.Log.Error("2FA speichern", "user", ss.User, "err", err)
			ok = false
		}
	}
	if !ok {
		s.render(w, "enroll.html", http.StatusUnauthorized, page{Title: "Zwei-Faktor-Anmeldung einrichten", CSRF: ss.CSRF,
			Error: "Der Code passt nicht. Bitte Uhrzeit des Handys prüfen und erneut eingeben.",
			Data:  map[string]any{"Secret": groupSecret(ss.PendingSecret), "URI": totp.URI("hAI.SERV "+s.Config.Hostname, ss.User, ss.PendingSecret)}})
		return
	}
	s.sessions.useCounter(ss.User, c)
	s.setCookie(w, s.sessions.upgrade(ss, stageAuth))
	s.Log.Info("2FA eingerichtet", "user", ss.User)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, ss *session) {
	s.sessions.delete(ss.ID)
	s.clearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, ss *session) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	agentOK, agentVer := false, ""
	if s.AgentStatus != nil {
		if res, err := s.AgentStatus(ctx); err == nil {
			agentOK, agentVer = true, res["version"]
		}
	}
	s.render(w, "dashboard.html", http.StatusOK, page{Title: "Übersicht", CSRF: ss.CSRF, Data: map[string]any{
		"User": ss.User, "Config": s.Config, "AgentOK": agentOK, "AgentVersion": agentVer}})
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	ok := true
	if s.AgentStatus != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		_, err := s.AgentStatus(ctx)
		ok = err == nil
	}
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"panel":"ok","agent":"nicht erreichbar"}` + "\n"))
		return
	}
	_, _ = w.Write([]byte(`{"panel":"ok","agent":"ok"}` + "\n"))
}
