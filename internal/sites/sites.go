// Package sites legt Domains und Subdomains an und löscht sie wieder.
// Jede Domain bekommt einen eigenen Systembenutzer, eine eigene PHP-FPM-Instanz
// und einen nginx-Eintrag. Jede Änderung wird mit "nginx -t" geprüft und bei
// einem Fehler vollständig zurückgenommen.
package sites

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/packages"
	"github.com/jbkunama1/hAI.SERV/internal/validate"
)

// Site ist eine Domain oder Subdomain.
type Site struct {
	Name    string    `json:"name"`
	Parent  string    `json:"parent,omitempty"`
	User    string    `json:"user"`
	DocRoot string    `json:"docroot"`
	PHP     string    `json:"php"`
	WWW     bool      `json:"www"`
	SSL     bool      `json:"ssl"`
	CertEnd time.Time `json:"cert_not_after,omitempty"`
	Created time.Time `json:"created"`
}

// Fehler, die das Panel verständlich anzeigen kann.
var (
	ErrExists       = errors.New("Domain ist bereits angelegt")
	ErrNotFound     = errors.New("Domain nicht gefunden")
	ErrHasChildren  = errors.New("Domain hat noch Subdomains – zuerst löschen oder 'cascade' wählen")
	ErrBadParent    = errors.New("Subdomain muss auf die übergeordnete Domain enden")
	ErrNoWebserver  = errors.New("Webserver (nginx + PHP-FPM) ist nicht installiert")
	ErrParentIsSub  = errors.New("Subdomains von Subdomains werden nicht unterstützt")
	ErrNotSubdomain = errors.New("das ist keine Subdomain")
)

// Manager verwaltet die Sites. Root ist ein Präfix für alle Pfade (Tests).
type Manager struct {
	Root      string
	StatePath string
	Run       packages.Runner
	Now       func() time.Time
	// InUse meldet, ob eine Domain noch von einem anderen Modul (z. B. Mail)
	// benutzt wird; dann wird das Löschen abgelehnt.
	InUse func(name string) error

	mu sync.Mutex
}

func (m *Manager) p(path string) string { return filepath.Join(m.Root, path) }

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// --- Zustand ----------------------------------------------------------------

func (m *Manager) load() (map[string]Site, error) {
	s := map[string]Site{}
	err := config.ReadJSON(m.p(m.StatePath), &s)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	return s, err
}

func (m *Manager) save(s map[string]Site) error {
	return config.WriteJSON(m.p(m.StatePath), s, 0o640)
}

// List liefert alle Sites, Domains zuerst, Subdomains direkt darunter.
func (m *Manager) List() ([]Site, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return nil, err
	}
	out := make([]Site, 0, len(s))
	for _, v := range s {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return sortKey(out[i]) < sortKey(out[j]) })
	return out, nil
}

func sortKey(s Site) string {
	if s.Parent == "" {
		return s.Name + "\x00"
	}
	return s.Parent + "\x00" + s.Name
}

// --- Namen und Pfade --------------------------------------------------------

// UserName leitet einen eindeutigen Linux-Benutzernamen (max. 32 Zeichen) ab.
func UserName(domain string) string {
	h := sha256.Sum256([]byte(domain))
	base := strings.NewReplacer(".", "_", "-", "_").Replace(domain)
	if len(base) > 22 {
		base = base[:22]
	}
	return "w_" + base + "_" + hex.EncodeToString(h[:])[:6]
}

func vhostPath(name string) string   { return "/etc/nginx/sites-available/hserv-" + name + ".conf" }
func enabledPath(name string) string { return "/etc/nginx/sites-enabled/hserv-" + name + ".conf" }
func poolPath(php, name string) string {
	return "/etc/php/" + php + "/fpm/pool.d/hserv-" + name + ".conf"
}
func socketPath(name string) string { return "/run/php/hserv-" + name + ".sock" }
func baseDir(name string) string    { return "/var/www/" + name }

// PHPVersion sucht die höchste installierte PHP-FPM-Version.
func (m *Manager) PHPVersion() (string, error) {
	dirs, _ := filepath.Glob(m.p("/etc/php/*/fpm"))
	best, bestNum := "", -1.0
	for _, d := range dirs {
		v := filepath.Base(filepath.Dir(d))
		n, err := strconv.ParseFloat(v, 64)
		if err == nil && n > bestNum {
			best, bestNum = v, n
		}
	}
	if best == "" {
		return "", ErrNoWebserver
	}
	if _, err := os.Stat(m.p("/etc/nginx/sites-available")); err != nil {
		return "", ErrNoWebserver
	}
	return best, nil
}

// --- Vorlagen ---------------------------------------------------------------

// ACMEWebroot ist das Verzeichnis für Let's-Encrypt-Prüfdateien (für nginx lesbar).
const ACMEWebroot = "/var/lib/hserv-acme"

// CertDir liefert das Zertifikatsverzeichnis einer Site.
func CertDir(name string) string { return "/etc/hserv/ssl/" + name }

var vhostTpl = template.Must(template.New("vhost").Parse(`# Verwaltet von hAI.SERV – Änderungen werden überschrieben.
{{define "body"}}
    root {{.DocRoot}};
    index index.php index.html;

    access_log {{.LogDir}}/{{.Name}}.access.log;
    error_log  {{.LogDir}}/{{.Name}}.error.log;

    client_max_body_size 64m;

    location ~ /\.(?!well-known) {
        deny all;
    }
    location / {
        try_files $uri $uri/ /index.php?$args;
    }
    location ~ \.php$ {
        try_files $uri =404;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:{{.Socket}};
    }
{{- end}}
server {
    listen 80;
    listen [::]:80;
    server_name {{.Name}}{{if .WWW}} www.{{.Name}}{{end}};

    location ^~ /.well-known/acme-challenge/ {
        root ` + ACMEWebroot + `;
        default_type text/plain;
    }
{{- if .SSL}}
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name {{.Name}}{{if .WWW}} www.{{.Name}}{{end}};

    ssl_certificate     {{.CertDir}}/fullchain.pem;
    ssl_certificate_key {{.CertDir}}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:hserv:10m;
    add_header Strict-Transport-Security "max-age=31536000" always;
{{template "body" .}}
}
{{- else}}
{{template "body" .}}
}
{{- end}}
`))

var poolTpl = template.Must(template.New("pool").Parse(`; Verwaltet von hAI.SERV – Änderungen werden überschrieben.
[hserv-{{.Name}}]
user = {{.User}}
group = {{.User}}
listen = {{.Socket}}
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 5
pm.process_idle_timeout = 30s
pm.max_requests = 500
security.limit_extensions = .php
php_admin_value[open_basedir] = {{.Base}}/:/usr/share/php/
php_admin_value[upload_tmp_dir] = {{.Base}}/tmp
php_admin_value[session.save_path] = {{.Base}}/tmp
php_admin_value[sys_temp_dir] = {{.Base}}/tmp
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec
php_admin_flag[expose_php] = off
`))

const placeholder = `<!doctype html><html lang="de"><meta charset="utf-8"><title>%[1]s</title>
<body style="font-family:system-ui;display:grid;place-items:center;min-height:90vh;background:#0f172a;color:#e2e8f0">
<div style="text-align:center"><div style="font-size:3rem">🦈</div><h1>%[1]s</h1><p>Diese Website wird von hAI.SERV bereitgestellt.</p></div></body></html>
`

func render(t *template.Template, v any) ([]byte, error) {
	var b bytes.Buffer
	err := t.Execute(&b, v)
	return b.Bytes(), err
}

// --- Rücknahme bei Fehlern --------------------------------------------------

type undo []func()

func (u *undo) add(f func()) { *u = append(*u, f) }

// last merkt f für ganz zum Schluss der Rücknahme vor (z. B. Dienste neu laden).
func (u *undo) last(f func()) { *u = append([]func(){f}, *u...) }
func (u undo) run() {
	for i := len(u) - 1; i >= 0; i-- {
		u[i]()
	}
}

func (m *Manager) cmd(ctx context.Context, name string, args ...string) error {
	out, err := m.Run(ctx, nil, name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) writeFile(path string, data []byte, perm os.FileMode, u *undo) error {
	full := m.p(path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(full, data, perm); err != nil {
		return err
	}
	u.add(func() { os.Remove(full) })
	return nil
}

// reload lädt einen Dienst neu – mit systemd oder direkt (Container ohne systemd).
func (m *Manager) reload(ctx context.Context, svc, php string) error {
	if _, err := os.Stat(m.p("/run/systemd/system")); err == nil {
		return m.cmd(ctx, "systemctl", "reload", svc)
	}
	if svc == "nginx" {
		return m.cmd(ctx, "nginx", "-s", "reload")
	}
	pid, err := os.ReadFile(m.p("/run/php/php" + php + "-fpm.pid"))
	if err != nil {
		return fmt.Errorf("PHP-FPM läuft nicht: %w", err)
	}
	return m.cmd(ctx, "kill", "-USR2", strings.TrimSpace(string(pid)))
}

func (m *Manager) activate(ctx context.Context, php string, withPool bool) error {
	if err := m.cmd(ctx, "nginx", "-t", "-q"); err != nil {
		return fmt.Errorf("nginx-Prüfung fehlgeschlagen: %w", err)
	}
	if withPool {
		if err := m.cmd(ctx, "php-fpm"+php, "-t"); err != nil {
			return fmt.Errorf("PHP-FPM-Prüfung fehlgeschlagen: %w", err)
		}
		if err := m.reload(ctx, "php"+php+"-fpm", php); err != nil {
			return err
		}
	}
	return m.reload(ctx, "nginx", php)
}

// --- Anlegen ----------------------------------------------------------------

// CreateDomain legt eine Domain mit eigenem Benutzer und PHP-FPM-Pool an.
func (m *Manager) CreateDomain(ctx context.Context, name string, www bool) (Site, error) {
	if err := validate.Domain(name); err != nil {
		return Site{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.load()
	if err != nil {
		return Site{}, err
	}
	if _, ok := state[name]; ok {
		return Site{}, ErrExists
	}
	for _, s := range state {
		if s.Parent == "" && strings.HasSuffix(name, "."+s.Name) {
			return Site{}, fmt.Errorf("%s liegt unter %s – bitte als Subdomain anlegen", name, s.Name)
		}
	}
	php, err := m.PHPVersion()
	if err != nil {
		return Site{}, err
	}
	base := baseDir(name)
	site := Site{Name: name, User: UserName(name), DocRoot: base + "/htdocs", PHP: php, WWW: www, Created: m.now().UTC()}

	var u undo
	ok := false
	defer func() {
		if !ok {
			u.run()
		}
	}()
	if err := m.cmd(ctx, "useradd", "--home-dir", base, "--no-create-home", "--shell", "/usr/sbin/nologin", "--user-group", site.User); err != nil {
		return Site{}, err
	}
	u.add(func() { _ = m.cmd(context.Background(), "userdel", site.User) })
	u.add(func() { os.RemoveAll(m.p(base)) })
	dirs := []struct {
		path, mode, group string
	}{{base, "0750", "www-data"}, {base + "/htdocs", "0750", "www-data"}, {base + "/logs", "0750", site.User}, {base + "/tmp", "0700", site.User}}
	for _, d := range dirs {
		if err := m.cmd(ctx, "install", "-d", "-m", d.mode, "-o", site.User, "-g", d.group, d.path); err != nil {
			return Site{}, err
		}
	}
	if err := m.writeFile(base+"/htdocs/index.html", []byte(fmt.Sprintf(placeholder, name)), 0o640, &u); err != nil {
		return Site{}, err
	}
	if err := m.cmd(ctx, "chown", site.User+":www-data", base+"/htdocs/index.html"); err != nil {
		return Site{}, err
	}
	pool, err := render(poolTpl, map[string]any{"Name": name, "User": site.User, "Socket": socketPath(name), "Base": base})
	if err != nil {
		return Site{}, err
	}
	if err := m.writeFile(poolPath(php, name), pool, 0o644, &u); err != nil {
		return Site{}, err
	}
	if err := m.writeVhost(site, &u); err != nil {
		return Site{}, err
	}
	if err := m.activate(ctx, php, true); err != nil {
		u.last(func() { _ = m.activate(context.Background(), php, true) })
		return Site{}, err
	}
	state[name] = site
	if err := m.save(state); err != nil {
		return Site{}, err
	}
	ok = true
	return site, nil
}

func owner(s Site) string {
	if s.Parent != "" {
		return s.Parent
	}
	return s.Name
}

func (m *Manager) writeVhost(s Site, u *undo) error {
	v, err := render(vhostTpl, map[string]any{"Name": s.Name, "WWW": s.WWW, "DocRoot": s.DocRoot, "Socket": socketPath(owner(s)),
		"LogDir": baseDir(owner(s)) + "/logs", "SSL": s.SSL, "CertDir": CertDir(s.Name)})
	if err != nil {
		return err
	}
	if err := m.writeFile(vhostPath(s.Name), v, 0o644, u); err != nil {
		return err
	}
	link := m.p(enabledPath(s.Name))
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return err
	}
	_ = os.Remove(link)
	if err := os.Symlink(vhostPath(s.Name), link); err != nil {
		return err
	}
	u.add(func() { os.Remove(link) })
	return nil
}

// CreateSubdomain legt eine Subdomain an, die Benutzer und PHP-Pool der Domain nutzt.
func (m *Manager) CreateSubdomain(ctx context.Context, name, parent string) (Site, error) {
	if err := validate.Domain(name); err != nil {
		return Site{}, err
	}
	if !strings.HasSuffix(name, "."+parent) {
		return Site{}, ErrBadParent
	}
	label := strings.TrimSuffix(name, "."+parent)
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.load()
	if err != nil {
		return Site{}, err
	}
	if _, ok := state[name]; ok {
		return Site{}, ErrExists
	}
	p, ok := state[parent]
	if !ok {
		return Site{}, ErrNotFound
	}
	if p.Parent != "" {
		return Site{}, ErrParentIsSub
	}
	base := baseDir(parent)
	site := Site{Name: name, Parent: parent, User: p.User, DocRoot: base + "/subdomains/" + label + "/htdocs", PHP: p.PHP, Created: m.now().UTC()}

	var u undo
	done := false
	defer func() {
		if !done {
			u.run()
		}
	}()
	u.add(func() { os.RemoveAll(m.p(base + "/subdomains/" + label)) })
	for _, d := range []string{base + "/subdomains", base + "/subdomains/" + label, site.DocRoot} {
		if err := m.cmd(ctx, "install", "-d", "-m", "0750", "-o", p.User, "-g", "www-data", d); err != nil {
			return Site{}, err
		}
	}
	if err := m.writeFile(site.DocRoot+"/index.html", []byte(fmt.Sprintf(placeholder, name)), 0o640, &u); err != nil {
		return Site{}, err
	}
	if err := m.cmd(ctx, "chown", p.User+":www-data", site.DocRoot+"/index.html"); err != nil {
		return Site{}, err
	}
	if err := m.writeVhost(site, &u); err != nil {
		return Site{}, err
	}
	if err := m.activate(ctx, p.PHP, false); err != nil {
		u.last(func() { _ = m.activate(context.Background(), p.PHP, false) })
		return Site{}, err
	}
	state[name] = site
	if err := m.save(state); err != nil {
		return Site{}, err
	}
	done = true
	return site, nil
}

// --- Löschen ----------------------------------------------------------------

// Delete löscht eine Domain oder Subdomain. Die Dateien werden vorher nach
// /var/lib/hserv/trash gesichert. Bei cascade werden Subdomains mit gelöscht.
func (m *Manager) Delete(ctx context.Context, name string, cascade bool) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.load()
	if err != nil {
		return nil, err
	}
	s, ok := state[name]
	if !ok {
		return nil, ErrNotFound
	}
	var children []Site
	for _, c := range state {
		if c.Parent == name {
			children = append(children, c)
		}
	}
	if len(children) > 0 && !cascade {
		return nil, ErrHasChildren
	}
	if m.InUse != nil {
		if err := m.InUse(name); err != nil {
			return nil, err
		}
	}
	stamp := m.now().UTC().Format("20060102-150405")
	trash := "/var/lib/hserv/trash"
	if err := os.MkdirAll(m.p(trash), 0o700); err != nil {
		return nil, err
	}
	var removed []string
	for _, c := range append(children, s) {
		_ = os.Remove(m.p(enabledPath(c.Name)))
		_ = os.Remove(m.p(vhostPath(c.Name)))
		_ = os.RemoveAll(m.p(CertDir(c.Name)))
		removed = append(removed, c.Name)
	}
	if s.Parent == "" {
		_ = os.Remove(m.p(poolPath(s.PHP, s.Name)))
	}
	if err := m.activate(ctx, s.PHP, s.Parent == ""); err != nil {
		return nil, err
	}
	// Dateien sichern und entfernen
	dir := baseDir(name)
	if s.Parent != "" {
		dir = filepath.Dir(s.DocRoot)
	}
	archive := fmt.Sprintf("%s/%s-%s.tar.gz", trash, name, stamp)
	if _, err := os.Stat(m.p(dir)); err == nil {
		if err := m.cmd(ctx, "tar", "-czf", archive, "-C", filepath.Dir(dir), filepath.Base(dir)); err != nil {
			return nil, err
		}
		if err := os.RemoveAll(m.p(dir)); err != nil {
			return nil, err
		}
	}
	if s.Parent == "" {
		if err := m.cmd(ctx, "userdel", s.User); err != nil {
			return nil, err
		}
	}
	for _, n := range removed {
		delete(state, n)
	}
	return removed, m.save(state)
}

// MarshalList kodiert eine Liste für das Agent-Protokoll.
func MarshalList(l []Site) string {
	b, _ := json.Marshal(l)
	return string(b)
}

// Get liefert eine Site.
func (m *Manager) Get(name string) (Site, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.load()
	if err != nil {
		return Site{}, err
	}
	s, ok := state[name]
	if !ok {
		return Site{}, ErrNotFound
	}
	return s, nil
}

// Names liefert die Hostnamen, die ein Zertifikat abdecken muss.
func (s Site) Names() []string {
	if s.WWW {
		return []string{s.Name, "www." + s.Name}
	}
	return []string{s.Name}
}

// EnableSSL schaltet HTTPS für eine Site ein, nachdem das Zertifikat unter
// CertDir liegt. Bei einem Fehler bleibt der alte nginx-Eintrag erhalten.
func (m *Manager) EnableSSL(ctx context.Context, name string, notAfter time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, err := m.load()
	if err != nil {
		return err
	}
	s, ok := state[name]
	if !ok {
		return ErrNotFound
	}
	old, err := os.ReadFile(m.p(vhostPath(name)))
	if err != nil {
		return err
	}
	s.SSL, s.CertEnd = true, notAfter.UTC()
	var u undo
	if err := m.writeVhost(s, &u); err != nil {
		return err
	}
	if err := m.activate(ctx, s.PHP, false); err != nil {
		_ = os.WriteFile(m.p(vhostPath(name)), old, 0o644)
		_ = m.activate(context.Background(), s.PHP, false)
		return err
	}
	state[name] = s
	return m.save(state)
}

// ReloadNginx prüft und lädt nginx neu.
func (m *Manager) ReloadNginx(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.cmd(ctx, "nginx", "-t", "-q"); err != nil {
		return err
	}
	return m.reload(ctx, "nginx", "")
}

// Activate prüft nginx (und bei withPool PHP-FPM) und lädt beides neu. Andere
// Module wie das Webmail nutzen das für ihre eigenen Dateien.
func (m *Manager) Activate(ctx context.Context, php string, withPool bool) error {
	return m.activate(ctx, php, withPool)
}
