// Package webmail installiert SnappyMail als Webmail für den Mailserver.
//
// Der Code liegt schreibgeschützt (root) unter /usr/share/hserv-webmail/<version>,
// die Daten unter /var/lib/hserv-webmail, PHP läuft in einem eigenen Pool als
// Benutzer hserv-webmail. Die Version ist fest mit Prüfsumme hinterlegt.
package webmail

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/packages"
	"github.com/jbkunama1/hAI.SERV/internal/sites"
	"github.com/jbkunama1/hAI.SERV/internal/ssl"
)

// Fest hinterlegte SnappyMail-Version.
const (
	Version = "3.3.3"
	SHA256  = "fc94480050e3d8a4dea4911561444a09ca881f17a46e527fa75ff830217ab88d"
	URL     = "https://github.com/the-djmaze/snappymail/releases/download/v" + Version + "/snappymail-" + Version + ".tar.gz"

	CodeDir = "/usr/share/hserv-webmail"
	DataDir = "/var/lib/hserv-webmail"
	User    = "hserv-webmail"
	Name    = "webmail" // Dateiname für Pool und vhost
)

// Fehler.
var (
	ErrNoMail     = errors.New("Webmail braucht den Mailserver (Komponente mail)")
	ErrChecksum   = errors.New("Prüfsumme des SnappyMail-Pakets stimmt nicht")
	ErrHostIsSite = errors.New("der Hostname ist schon als Domain angelegt – Webmail braucht ihn für sich")
	ErrNotInst    = errors.New("Webmail ist nicht installiert")
	ErrNoMailTLS  = errors.New("zuerst Mail für mindestens eine Domain einschalten (hserv mail enable DOMAIN)")
)

// Status beschreibt die Installation.
type Status struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	URL       string `json:"url"`
}

// Manager installiert und entfernt das Webmail.
type Manager struct {
	Root       string
	ConfigPath string
	Sites      *sites.Manager
	Run        packages.Runner
	// Fetch lädt das Paket; leer = HTTP-Download von URL.
	Fetch func(ctx context.Context) ([]byte, error)
	// SHA256 überschreibt die Prüfsumme (nur für Tests).
	SHA256 string

	mu sync.Mutex
}

func (m *Manager) p(path string) string { return filepath.Join(m.Root, path) }

func (m *Manager) cmd(ctx context.Context, name string, args ...string) error {
	out, err := m.Run(ctx, nil, name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) config() (config.Config, error) {
	var c config.Config
	return c, config.ReadJSON(m.p(m.ConfigPath), &c)
}

func (m *Manager) fetch(ctx context.Context) ([]byte, error) {
	if m.Fetch != nil {
		return m.Fetch(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, URL, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Download SnappyMail: HTTP %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 100<<20))
}

// extract entpackt ein tar.gz sicher nach dir (keine absoluten Pfade, kein "..",
// keine Links nach außen).
func extract(data []byte, dir string) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(h.Name)
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("unsicherer Pfad im Paket: %q", h.Name)
		}
		target := filepath.Join(dir, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, io.LimitReader(tr, 50<<20)); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		default:
			// Links und Sonderdateien werden nicht übernommen.
		}
	}
}

func (m *Manager) codeDir() string { return CodeDir + "/" + Version }

func (m *Manager) installed() bool {
	_, err := os.Lstat(m.p(sitesEnabled()))
	return err == nil
}

func vhostPath() string    { return "/etc/nginx/sites-available/hserv-" + Name + ".conf" }
func sitesEnabled() string { return ssl.WebmailVhost }
func poolPath(php string) string {
	return "/etc/php/" + php + "/fpm/pool.d/hserv-" + Name + ".conf"
}

// Status liefert den Installationsstand.
func (m *Manager) Status() (Status, error) {
	c, err := m.config()
	if err != nil {
		return Status{}, err
	}
	if !m.installed() {
		return Status{}, nil
	}
	return Status{Installed: true, Version: Version, URL: "https://" + c.Hostname + "/"}, nil
}

// Install lädt SnappyMail, prüft die Prüfsumme und richtet Pool und vhost ein.
// Ein zweiter Aufruf aktualisiert die Dateien (idempotent).
func (m *Manager) Install(ctx context.Context) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.config()
	if err != nil {
		return Status{}, err
	}
	hasMail := false
	for _, x := range c.Components {
		if x == "mail" {
			hasMail = true
		}
	}
	if !hasMail {
		return Status{}, ErrNoMail
	}
	if m.Sites != nil {
		if _, err := m.Sites.Get(c.Hostname); err == nil {
			return Status{}, ErrHostIsSite
		}
	}
	if _, err := os.Stat(m.p("/etc/hserv/mail/tls.crt")); err != nil {
		return Status{}, ErrNoMailTLS
	}
	php, err := m.Sites.PHPVersion()
	if err != nil {
		return Status{}, err
	}
	// 1. Code
	code := m.p(m.codeDir())
	if _, err := os.Stat(code + "/index.php"); err != nil {
		data, err := m.fetch(ctx)
		if err != nil {
			return Status{}, err
		}
		sum := sha256.Sum256(data)
		want := SHA256
		if m.SHA256 != "" {
			want = m.SHA256
		}
		if hex.EncodeToString(sum[:]) != want {
			return Status{}, ErrChecksum
		}
		tmp := code + ".tmp"
		_ = os.RemoveAll(tmp)
		if err := extract(data, tmp); err != nil {
			_ = os.RemoveAll(tmp)
			return Status{}, err
		}
		if err := os.Rename(tmp, code); err != nil {
			return Status{}, err
		}
	}
	// Datenordner außerhalb des Webroots
	if err := os.WriteFile(code+"/include.php", []byte(includePHP), 0o644); err != nil {
		return Status{}, err
	}
	_ = os.RemoveAll(code + "/data")
	// 2. Benutzer und Daten
	if _, err := user.Lookup(User); err != nil {
		if err := m.cmd(ctx, "useradd", "--system", "--user-group", "--home-dir", DataDir, "--no-create-home", "--shell", "/usr/sbin/nologin", User); err != nil {
			return Status{}, err
		}
	}
	dom := DataDir + "/_data_/_default_/domains"
	cfg := DataDir + "/_data_/_default_/configs"
	for _, d := range []string{DataDir, DataDir + "/tmp", dom, cfg} {
		if err := os.MkdirAll(m.p(d), 0o750); err != nil {
			return Status{}, err
		}
	}
	if err := os.WriteFile(m.p(dom+"/default.json"), []byte(domainJSON), 0o640); err != nil {
		return Status{}, err
	}
	if _, err := os.Stat(m.p(cfg + "/application.ini")); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(m.p(cfg+"/application.ini"), []byte(applicationINI), 0o640); err != nil {
			return Status{}, err
		}
	}
	if err := m.cmd(ctx, "chown", "-R", User+":"+User, DataDir); err != nil {
		return Status{}, err
	}
	// 3. PHP-FPM-Pool und nginx
	var pool, vhost bytes.Buffer
	vars := map[string]string{"User": User, "Code": m.codeDir(), "Data": DataDir, "Host": c.Hostname,
		"Socket": "/run/php/hserv-" + Name + ".sock", "Cert": "/etc/hserv/mail/tls.crt", "Key": "/etc/hserv/mail/tls.key"}
	if err := poolTpl.Execute(&pool, vars); err != nil {
		return Status{}, err
	}
	if err := vhostTpl.Execute(&vhost, vars); err != nil {
		return Status{}, err
	}
	if err := os.WriteFile(m.p(poolPath(php)), pool.Bytes(), 0o644); err != nil {
		return Status{}, err
	}
	if err := os.WriteFile(m.p(vhostPath()), vhost.Bytes(), 0o644); err != nil {
		return Status{}, err
	}
	// Der Webmail-vhost übernimmt Port 80 für den Hostnamen (inkl. ACME-Prüfung).
	_ = os.Remove(m.p(ssl.PanelSnippet))
	_ = os.Remove(m.p(sitesEnabled()))
	if err := os.Symlink(vhostPath(), m.p(sitesEnabled())); err != nil {
		return Status{}, err
	}
	if err := m.Sites.Activate(ctx, php, true); err != nil {
		_ = os.Remove(m.p(sitesEnabled()))
		_ = os.Remove(m.p(poolPath(php)))
		_ = m.Sites.Activate(context.Background(), php, true)
		return Status{}, err
	}
	return Status{Installed: true, Version: Version, URL: "https://" + c.Hostname + "/"}, nil
}

// Remove schaltet das Webmail ab. Code und Daten (Einstellungen, Kontakte)
// bleiben erhalten.
func (m *Manager) Remove(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.installed() {
		return ErrNotInst
	}
	php, err := m.Sites.PHPVersion()
	if err != nil {
		return err
	}
	_ = os.Remove(m.p(sitesEnabled()))
	_ = os.Remove(m.p(vhostPath()))
	_ = os.Remove(m.p(poolPath(php)))
	// Panel-Zertifikat vorhanden: ACME-Eintrag für Verlängerungen wiederherstellen.
	if c, err := m.config(); err == nil {
		if _, err := os.Stat(m.p(ssl.PanelCert)); err == nil {
			_ = os.WriteFile(m.p(ssl.PanelSnippet), []byte(ssl.PanelSnippetContent(c.Hostname)), 0o644)
		}
	}
	return m.Sites.Activate(ctx, php, true)
}

const includePHP = `<?php
// Verwaltet von hAI.SERV – Datenordner außerhalb des Webroots.
define('APP_DATA_FOLDER_PATH', '` + DataDir + `/');
`

// Zugriff auf den lokalen Mailserver: IMAP 993 (TLS), SMTP 587 (STARTTLS mit
// Anmeldung), Sieve 4190 (STARTTLS). Zertifikatsprüfung ist auf localhost aus,
// weil das Mail-Zertifikat für den Hostnamen ausgestellt ist.
const domainJSON = `{
    "IMAP": {"host": "127.0.0.1", "port": 993, "type": 1, "timeout": 300, "shortLogin": false, "lowerLogin": true,
        "sasl": ["PLAIN", "LOGIN"],
        "ssl": {"verify_peer": false, "verify_peer_name": false, "allow_self_signed": true, "SNI_enabled": true, "disable_compression": true, "security_level": 1},
        "disabled_capabilities": ["METADATA", "OBJECTID", "PREVIEW", "STATUS=SIZE"],
        "use_expunge_all_on_delete": false, "fast_simple_search": true, "force_select": false, "message_all_headers": false, "message_list_limit": 10000, "search_filter": ""},
    "SMTP": {"host": "127.0.0.1", "port": 587, "type": 2, "timeout": 60, "shortLogin": false, "lowerLogin": true,
        "sasl": ["PLAIN", "LOGIN"],
        "ssl": {"verify_peer": false, "verify_peer_name": false, "allow_self_signed": true, "SNI_enabled": true, "disable_compression": true, "security_level": 1},
        "useAuth": true, "setSender": false, "usePhpMail": false},
    "Sieve": {"host": "127.0.0.1", "port": 4190, "type": 2, "timeout": 10, "shortLogin": false, "lowerLogin": true,
        "sasl": ["PLAIN", "LOGIN"],
        "ssl": {"verify_peer": false, "verify_peer_name": false, "allow_self_signed": true, "SNI_enabled": true, "disable_compression": true, "security_level": 1},
        "enabled": true},
    "whiteList": ""
}
`

const applicationINI = `; Verwaltet von hAI.SERV beim ersten Einrichten; weitere Werte ergänzt SnappyMail.
[security]
allow_admin_panel = Off
force_https = On
hide_x_mailer_header = On

[webmail]
title = "hAI.SERV Webmail"
language = "de"
allow_languages_on_settings = On

[login]
determine_user_language = On
`

var poolTpl = template.Must(template.New("pool").Parse(`; Verwaltet von hAI.SERV – Webmail (SnappyMail)
[hserv-webmail]
user = {{.User}}
group = {{.User}}
listen = {{.Socket}}
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 10
pm.process_idle_timeout = 60s
php_admin_value[open_basedir] = {{.Code}}/:{{.Data}}/
php_admin_value[upload_tmp_dir] = {{.Data}}/tmp
php_admin_value[sys_temp_dir] = {{.Data}}/tmp
php_admin_value[session.save_path] = {{.Data}}/tmp
php_admin_value[upload_max_filesize] = 25M
php_admin_value[post_max_size] = 30M
php_admin_flag[expose_php] = off
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,popen,pcntl_exec
`))

var vhostTpl = template.Must(template.New("vhost").Parse(`# Verwaltet von hAI.SERV – Webmail (SnappyMail)
server {
    listen 80;
    listen [::]:80;
    server_name {{.Host}};
    location ^~ /.well-known/acme-challenge/ {
        root /var/lib/hserv-acme;
        default_type text/plain;
    }
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name {{.Host}};
    root {{.Code}};
    index index.php;

    ssl_certificate {{.Cert}};
    ssl_certificate_key {{.Key}};
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy same-origin always;
    client_max_body_size 30m;

    location ~ ^/(data|snappymail/v/[^/]+/app)(/|$) { deny all; }
    location ~ /\. { deny all; }
    location ^~ /snappymail/v/ {
        location ~ \.php$ { deny all; }
        expires 30d;
        try_files $uri =404;
    }
    location = /index.php {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param HTTPS on;
        fastcgi_pass unix:{{.Socket}};
    }
    location ~ \.php$ { deny all; }
    location / { try_files $uri /index.php$is_args$args; }
}
`))
