// Package ssl holt Zertifikate von Let's Encrypt (ACME, HTTP-01), installiert
// sie für Sites und das Panel und verlängert sie automatisch.
package ssl

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/sites"
	"github.com/jbkunama1/hAI.SERV/internal/validate"
)

// LetsEncrypt ist das Standard-Verzeichnis.
const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

// RenewBefore legt fest, wie früh vor Ablauf verlängert wird.
const RenewBefore = 30 * 24 * time.Hour

// Panel-Zertifikat (für die Gruppe hserv lesbar).
const (
	PanelCert = "/etc/hserv/tls/acme.crt"
	PanelKey  = "/etc/hserv/tls/acme.key"
)

// Service verbindet ACME mit den Sites.
type Service struct {
	Root       string // Pfadpräfix für Tests
	ConfigPath string
	Sites      *sites.Manager
	Log        *slog.Logger
	// Issue ist austauschbar (Tests); Standard ist ACME.
	Issue func(ctx context.Context, names []string) (certPEM, keyPEM []byte, notAfter time.Time, err error)
	// Reload lädt nginx neu (nur für das Panel-ACME-Snippet nötig).
	Reload func(ctx context.Context) error
	// OnPanelCert wird nach jedem neuen Panel-Zertifikat aufgerufen (z. B. Mail-TLS aktualisieren).
	OnPanelCert func(ctx context.Context) error

	mu sync.Mutex
}

func (s *Service) p(path string) string { return filepath.Join(s.Root, path) }

func (s *Service) cfg() (config.Config, error) {
	var c config.Config
	err := config.ReadJSON(s.p(s.ConfigPath), &c)
	if c.ACMEURL == "" {
		c.ACMEURL = LetsEncrypt
	}
	return c, err
}

// --- ACME -------------------------------------------------------------------

func (s *Service) accountKey() (crypto.Signer, error) {
	path := s.p("/etc/hserv/acme/account.key")
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("account.key ist beschädigt")
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return k, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func httpClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return &http.Client{Timeout: 60 * time.Second}, nil
	}
	pemData, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, errors.New("CA-Datei enthält kein Zertifikat")
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}, nil
}

// ACMEIssue holt ein Zertifikat per HTTP-01 über das Webroot.
func (s *Service) ACMEIssue(ctx context.Context, names []string) ([]byte, []byte, time.Time, error) {
	c, err := s.cfg()
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	key, err := s.accountKey()
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	hc, err := httpClient(c.ACMECA)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	base := hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	fix := &locationFix{base: base}
	hc.Transport = fix
	cl := &acme.Client{Key: key, DirectoryURL: c.ACMEURL, HTTPClient: hc, UserAgent: "hAI.SERV"}
	acct := &acme.Account{}
	if c.AdminEmail != "" {
		acct.Contact = []string{"mailto:" + c.AdminEmail}
	}
	if _, err := cl.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, nil, time.Time{}, fmt.Errorf("ACME-Konto: %w", err)
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("Auftrag: %w", err)
	}
	dir := s.p(sites.ACMEWebroot + "/.well-known/acme-challenge")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, time.Time{}, err
	}
	for _, u := range order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return nil, nil, time.Time{}, err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var ch *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "http-01" {
				ch = c
			}
		}
		if ch == nil {
			return nil, nil, time.Time{}, fmt.Errorf("%s: keine HTTP-01-Prüfung angeboten", z.Identifier.Value)
		}
		body, err := cl.HTTP01ChallengeResponse(ch.Token)
		if err != nil {
			return nil, nil, time.Time{}, err
		}
		tokenFile := filepath.Join(dir, filepath.Base(ch.Token))
		if err := os.WriteFile(tokenFile, []byte(body), 0o644); err != nil {
			return nil, nil, time.Time{}, err
		}
		defer os.Remove(tokenFile)
		if _, err := cl.Accept(ctx, ch); err != nil {
			return nil, nil, time.Time{}, err
		}
		if _, err := cl.WaitAuthorization(ctx, z.URI); err != nil {
			return nil, nil, time.Time{}, fmt.Errorf("%s: Prüfung fehlgeschlagen (zeigt DNS auf diesen Server, ist Port 80 offen?): %w", z.Identifier.Value, err)
		}
	}
	orderURI := order.URI
	if order, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return nil, nil, time.Time{}, err
	}
	fix.set(order.FinalizeURL, orderURI)
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, certKey)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	ders, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("Zertifikat: %w", err)
	}
	var chain []byte
	for _, d := range ders {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	leaf, err := x509.ParseCertificate(ders[0])
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	kder, _ := x509.MarshalECPrivateKey(certKey)
	return chain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), leaf.NotAfter, nil
}

func (s *Service) issue(ctx context.Context, names []string) ([]byte, []byte, time.Time, error) {
	if s.Issue != nil {
		return s.Issue(ctx, names)
	}
	return s.ACMEIssue(ctx, names)
}

// --- Dateien ----------------------------------------------------------------

func writeFiles(certPath, keyPath string, cert, key []byte, keyPerm os.FileMode, gid int) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		data []byte
		perm os.FileMode
	}{{keyPath, key, keyPerm}, {certPath, cert, 0o644}} {
		tmp := f.path + ".tmp"
		if err := os.WriteFile(tmp, f.data, f.perm); err != nil {
			return err
		}
		if gid >= 0 {
			if err := os.Chown(tmp, 0, gid); err != nil {
				return err
			}
		}
		if err := os.Rename(tmp, f.path); err != nil {
			return err
		}
	}
	return nil
}

// NotAfter liest das Ablaufdatum einer PEM-Datei.
func NotAfter(path string) (time.Time, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return time.Time{}, errors.New("kein Zertifikat")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return c.NotAfter, nil
}

// --- Sites ------------------------------------------------------------------

// IssueSite holt ein Zertifikat für eine Site und schaltet HTTPS ein.
func (s *Service) IssueSite(ctx context.Context, name string) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	site, err := s.Sites.Get(name)
	if err != nil {
		return time.Time{}, err
	}
	cert, key, end, err := s.issue(ctx, site.Names())
	if err != nil {
		return time.Time{}, err
	}
	dir := s.p(sites.CertDir(name))
	if err := writeFiles(dir+"/fullchain.pem", dir+"/privkey.pem", cert, key, 0o600, -1); err != nil {
		return time.Time{}, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return time.Time{}, err
	}
	if err := s.Sites.EnableSSL(ctx, name, end); err != nil {
		return time.Time{}, err
	}
	s.Log.Info("Zertifikat installiert", "site", name, "gueltig_bis", end)
	return end, nil
}

// --- Panel ------------------------------------------------------------------

// PanelSnippet beantwortet die ACME-Prüfung für den Hostnamen, solange kein
// anderer vhost (eigene Site oder Webmail) dafür zuständig ist.
const PanelSnippet = "/etc/nginx/sites-enabled/hserv-panel-acme.conf"

// WebmailVhost ist der aktive vhost des Webmails; er beantwortet die ACME-Prüfung selbst.
const WebmailVhost = "/etc/nginx/sites-enabled/hserv-webmail.conf"

// PanelSnippetContent liefert den nginx-Eintrag für die ACME-Prüfung des Hostnamens.
func PanelSnippetContent(host string) string {
	return fmt.Sprintf("# Verwaltet von hAI.SERV\nserver {\n    listen 80;\n    listen [::]:80;\n    server_name %s;\n    location ^~ /.well-known/acme-challenge/ {\n        root %s;\n        default_type text/plain;\n    }\n    location / {\n        return 404;\n    }\n}\n", host, sites.ACMEWebroot)
}

// IssuePanel holt ein Zertifikat für den Hostnamen des Panels.
func (s *Service) IssuePanel(ctx context.Context, gid int) (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.cfg()
	if err != nil {
		return time.Time{}, err
	}
	if err := validate.Domain(c.Hostname); err != nil {
		return time.Time{}, err
	}
	// Ist der Hostname keine eigene Site, beantwortet ein kleiner nginx-Eintrag die Prüfung.
	_, webmailErr := os.Lstat(s.p(WebmailVhost))
	if _, err := s.Sites.Get(c.Hostname); err != nil && webmailErr != nil {
		snip := PanelSnippetContent(c.Hostname)
		if err := os.MkdirAll(filepath.Dir(s.p(PanelSnippet)), 0o755); err != nil {
			return time.Time{}, err
		}
		if err := os.WriteFile(s.p(PanelSnippet), []byte(snip), 0o644); err != nil {
			return time.Time{}, err
		}
		if s.Reload != nil {
			if err := s.Reload(ctx); err != nil {
				os.Remove(s.p(PanelSnippet))
				return time.Time{}, err
			}
		}
	}
	cert, key, end, err := s.issue(ctx, []string{c.Hostname})
	if err != nil {
		return time.Time{}, err
	}
	if err := writeFiles(s.p(PanelCert), s.p(PanelKey), cert, key, 0o640, gid); err != nil {
		return time.Time{}, err
	}
	s.Log.Info("Panel-Zertifikat installiert", "hostname", c.Hostname, "gueltig_bis", end)
	if s.OnPanelCert != nil {
		if err := s.OnPanelCert(ctx); err != nil {
			s.Log.Error("Zertifikat für Mail/Webmail nicht aktualisiert", "err", err)
		}
	}
	if _, err := os.Lstat(s.p(WebmailVhost)); err == nil && s.Reload != nil {
		if err := s.Reload(ctx); err != nil {
			s.Log.Error("nginx-Neuladen für Webmail fehlgeschlagen", "err", err)
		}
	}
	return end, nil
}

// --- Verlängerung -----------------------------------------------------------

// RenewDue verlängert alle Zertifikate, die bald ablaufen. Fehler einzelner
// Sites brechen den Lauf nicht ab.
func (s *Service) RenewDue(ctx context.Context, now time.Time, panelGID int) []string {
	var renewed []string
	list, err := s.Sites.List()
	if err != nil {
		s.Log.Error("Verlängerung: Sites", "err", err)
		return nil
	}
	for _, site := range list {
		if !site.SSL || site.CertEnd.Sub(now) > RenewBefore {
			continue
		}
		if _, err := s.IssueSite(ctx, site.Name); err != nil {
			s.Log.Error("Verlängerung fehlgeschlagen", "site", site.Name, "err", err)
			continue
		}
		renewed = append(renewed, site.Name)
	}
	if end, err := NotAfter(s.p(PanelCert)); err == nil && end.Sub(now) <= RenewBefore {
		if _, err := s.IssuePanel(ctx, panelGID); err != nil {
			s.Log.Error("Verlängerung Panel fehlgeschlagen", "err", err)
		} else {
			renewed = append(renewed, "panel")
		}
	}
	return renewed
}

// Loop prüft zweimal täglich, ob Zertifikate verlängert werden müssen.
func (s *Service) Loop(ctx context.Context, panelGID int) {
	t := time.NewTicker(12 * time.Hour)
	defer t.Stop()
	for {
		if r := s.RenewDue(ctx, time.Now(), panelGID); len(r) > 0 {
			s.Log.Info("Zertifikate verlängert", "namen", strings.Join(r, ","))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Days formatiert die Restlaufzeit.
func Days(end, now time.Time) string {
	if end.IsZero() {
		return "–"
	}
	return strconv.Itoa(int(end.Sub(now).Hours()/24)) + " Tage"
}

// locationFix ergänzt den Location-Header der Finalize-Antwort, wenn der
// ACME-Server ihn weglässt (RFC 8555 schreibt ihn dort nicht vor, die
// Bibliothek braucht ihn aber, um auf das Zertifikat zu warten).
type locationFix struct {
	base     http.RoundTripper
	mu       sync.Mutex
	finalize string
	order    string
}

func (l *locationFix) set(finalize, order string) {
	l.mu.Lock()
	l.finalize, l.order = finalize, order
	l.mu.Unlock()
}

func (l *locationFix) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := l.base.RoundTrip(r)
	if err != nil {
		return res, err
	}
	l.mu.Lock()
	f, o := l.finalize, l.order
	l.mu.Unlock()
	if f != "" && r.URL.String() == f && res.Header.Get("Location") == "" {
		res.Header.Set("Location", o)
	}
	return res, nil
}
