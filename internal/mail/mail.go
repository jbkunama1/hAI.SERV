// Package mail verwaltet den Mailserver: Postfix (SMTP), Dovecot (IMAP/POP3,
// LMTP, Sieve) und Rspamd (Spamfilter, DKIM). hAI.SERV hält den Zustand in
// /var/lib/hserv/mail.json und erzeugt daraus Postfix-Maps und die
// Dovecot-Benutzerdatei. Jede Änderung wird geprüft und erst dann aktiviert.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/jbkunama1/hAI.SERV/internal/config"
	"github.com/jbkunama1/hAI.SERV/internal/packages"
	"github.com/jbkunama1/hAI.SERV/internal/sites"
	"github.com/jbkunama1/hAI.SERV/internal/tlsutil"
	"github.com/jbkunama1/hAI.SERV/internal/validate"
)

// Pfade.
const (
	MapDir     = "/etc/postfix/hserv"
	UsersFile  = "/etc/dovecot/hserv-users"
	VMail      = "/var/vmail"
	DKIMDir    = "/var/lib/rspamd/dkim"
	MailTLSDir = "/etc/hserv/mail"
	Selector   = "hserv"
)

// Domain ist eine Maildomain.
type Domain struct {
	Name       string    `json:"name"`
	DKIMPublic string    `json:"dkim_public"`
	Created    time.Time `json:"created"`
}

// Mailbox ist ein Postfach.
type Mailbox struct {
	Address string    `json:"address"`
	Hash    string    `json:"hash"`
	QuotaMB int       `json:"quota_mb"`
	Created time.Time `json:"created"`
}

// Alias leitet eine Adresse an ein oder mehrere Ziele weiter.
type Alias struct {
	Source  string    `json:"source"`
	Targets []string  `json:"targets"`
	Created time.Time `json:"created"`
}

// State ist der gesamte Mailzustand.
type State struct {
	Domains   map[string]Domain  `json:"domains"`
	Mailboxes map[string]Mailbox `json:"mailboxes"`
	Aliases   map[string]Alias   `json:"aliases"`
}

// Fehler.
var (
	ErrNoSite        = errors.New("Domain ist in hAI.SERV nicht angelegt")
	ErrNotMailDomain = errors.New("Mail ist für diese Domain nicht eingeschaltet")
	ErrDomainExists  = errors.New("Mail ist für diese Domain schon eingeschaltet")
	ErrDomainInUse   = errors.New("Domain hat noch Postfächer oder Weiterleitungen")
	ErrExists        = errors.New("Adresse ist bereits vergeben")
	ErrNotFound      = errors.New("Adresse nicht gefunden")
	ErrBadAddress    = errors.New("ungültige E-Mail-Adresse")
	ErrBadPassword   = errors.New("Passwort: 12–128 Zeichen, ohne Doppelpunkt und Zeilenumbruch")
	ErrBadQuota      = errors.New("Quota: 0 (unbegrenzt) bis 102400 MB")
	ErrNoMail        = errors.New("Mailserver ist nicht installiert (Komponente mail)")
	ErrMailEnabled   = errors.New("Mail ist für diese Domain noch eingeschaltet – zuerst Postfächer löschen und Mail ausschalten")
)

var localRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._+-]{0,62}[a-z0-9])?$`)

// ParseAddress prüft eine Adresse und liefert Lokalteil und Domain.
func ParseAddress(a string) (string, string, error) {
	a = strings.ToLower(strings.TrimSpace(a))
	i := strings.LastIndexByte(a, '@')
	if i <= 0 {
		return "", "", ErrBadAddress
	}
	local, dom := a[:i], a[i+1:]
	if !localRe.MatchString(local) || strings.Contains(local, "..") || validate.Domain(dom) != nil {
		return "", "", ErrBadAddress
	}
	return local, dom, nil
}

func checkPassword(pw string) error {
	if len(pw) < 12 || len(pw) > 128 || strings.ContainsAny(pw, ":\r\n\x00") {
		return ErrBadPassword
	}
	return nil
}

// NewPassword erzeugt ein Passwort mit 20 Zeichen.
func NewPassword() (string, error) {
	const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = abc[int(b[i])%len(abc)]
	}
	return string(b), nil
}

// Manager verwaltet den Mailserver.
type Manager struct {
	Root       string
	StatePath  string
	ConfigPath string
	Sites      *sites.Manager
	Run        packages.Runner
	Now        func() time.Time

	mu sync.Mutex
}

func (m *Manager) p(path string) string { return filepath.Join(m.Root, path) }

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) load() (State, error) {
	s := State{Domains: map[string]Domain{}, Mailboxes: map[string]Mailbox{}, Aliases: map[string]Alias{}}
	err := config.ReadJSON(m.p(m.StatePath), &s)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if s.Domains == nil {
		s.Domains = map[string]Domain{}
	}
	if s.Mailboxes == nil {
		s.Mailboxes = map[string]Mailbox{}
	}
	if s.Aliases == nil {
		s.Aliases = map[string]Alias{}
	}
	return s, err
}

func (m *Manager) cmd(ctx context.Context, name string, args ...string) error {
	out, err := m.Run(ctx, nil, name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) output(ctx context.Context, name string, args ...string) (string, error) {
	out, err := m.Run(ctx, nil, name, args...)
	if err != nil {
		return "", fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func (m *Manager) systemd() bool {
	_, err := os.Stat(m.p("/run/systemd/system"))
	return err == nil
}

// --- Grundeinrichtung -------------------------------------------------------

// dovecotVersion liefert "2.3" oder "2.4".
func (m *Manager) dovecotVersion(ctx context.Context) (string, error) {
	v, err := m.output(ctx, "dovecot", "--version")
	if err != nil {
		return "", ErrNoMail
	}
	if strings.HasPrefix(v, "2.3") {
		return "2.3", nil
	}
	return "2.4", nil
}

func (m *Manager) vmailIDs(ctx context.Context) (int, int, error) {
	if u, err := user.Lookup("vmail"); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		return uid, gid, nil
	}
	if err := m.cmd(ctx, "useradd", "--system", "--user-group", "--home-dir", VMail, "--no-create-home", "--shell", "/usr/sbin/nologin", "vmail"); err != nil {
		return 0, 0, err
	}
	u, err := user.Lookup("vmail")
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

func (m *Manager) hostname() (string, error) {
	var c config.Config
	if err := config.ReadJSON(m.p(m.ConfigPath), &c); err != nil {
		return "", err
	}
	return c.Hostname, nil
}

// ensureTLS stellt das Mail-Zertifikat bereit: das Let's-Encrypt-Zertifikat des
// Panels, falls vorhanden, sonst ein selbstsigniertes.
func (m *Manager) ensureTLS(host string) (string, string, error) {
	crt, key := MailTLSDir+"/tls.crt", MailTLSDir+"/tls.key"
	if err := os.MkdirAll(m.p(MailTLSDir), 0o700); err != nil {
		return "", "", err
	}
	if c, err := os.ReadFile(m.p("/etc/hserv/tls/acme.crt")); err == nil {
		if k, err := os.ReadFile(m.p("/etc/hserv/tls/acme.key")); err == nil {
			if err := os.WriteFile(m.p(key), k, 0o600); err != nil {
				return "", "", err
			}
			return crt, key, os.WriteFile(m.p(crt), c, 0o644)
		}
	}
	if _, err := tlsutil.EnsureSelfSigned(m.p(crt), m.p(key), host, -1); err != nil {
		return "", "", err
	}
	return crt, key, os.Chmod(m.p(key), 0o600)
}

// Setup richtet Postfix, Dovecot und Rspamd einmalig für hAI.SERV ein.
func (m *Manager) setup(ctx context.Context) error {
	ver, err := m.dovecotVersion(ctx)
	if err != nil {
		return err
	}
	host, err := m.hostname()
	if err != nil {
		return err
	}
	uid, gid, err := m.vmailIDs(ctx)
	if err != nil {
		return err
	}
	if err := m.cmd(ctx, "install", "-d", "-m", "0750", "-o", "vmail", "-g", "vmail", VMail); err != nil {
		return err
	}
	crt, key, err := m.ensureTLS(host)
	if err != nil {
		return err
	}
	// Postfix
	settings := []string{
		"myhostname=" + host,
		"mydestination=localhost",
		"inet_interfaces=all",
		"virtual_mailbox_domains=hash:" + MapDir + "/vdomains",
		"virtual_mailbox_maps=hash:" + MapDir + "/vmailbox",
		"virtual_alias_maps=hash:" + MapDir + "/valias",
		"smtpd_sender_login_maps=hash:" + MapDir + "/vsenders",
		"virtual_transport=lmtp:unix:private/dovecot-lmtp",
		"smtpd_sasl_type=dovecot",
		"smtpd_sasl_path=private/auth",
		"smtpd_tls_cert_file=" + crt,
		"smtpd_tls_key_file=" + key,
		"smtpd_tls_security_level=may",
		"smtpd_tls_mandatory_protocols=>=TLSv1.2",
		"smtpd_tls_protocols=>=TLSv1.2",
		"smtp_tls_security_level=may",
		"smtpd_helo_required=yes",
		"disable_vrfy_command=yes",
		"smtpd_recipient_restrictions=permit_mynetworks,permit_sasl_authenticated,reject_unauth_destination",
		"smtpd_relay_restrictions=permit_mynetworks,permit_sasl_authenticated,reject_unauth_destination",
		"smtpd_milters=inet:127.0.0.1:11332",
		"non_smtpd_milters=inet:127.0.0.1:11332",
		"milter_default_action=accept",
		"milter_protocol=6",
		"message_size_limit=52428800",
	}
	if err := m.cmd(ctx, "postconf", append([]string{"-e"}, settings...)...); err != nil {
		return err
	}
	for _, svc := range []struct{ name, extra string }{{"submission", ""}, {"smtps", "smtpd_tls_wrappermode=yes"}} {
		if err := m.cmd(ctx, "postconf", "-M", svc.name+"/inet="+svc.name+" inet n - y - - smtpd"); err != nil {
			return err
		}
		opts := []string{"syslog_name=postfix/" + svc.name, "smtpd_tls_security_level=encrypt", "smtpd_sasl_auth_enable=yes",
			"smtpd_client_restrictions=permit_sasl_authenticated,reject", "smtpd_sender_restrictions=reject_sender_login_mismatch",
			"smtpd_recipient_restrictions=permit_sasl_authenticated,reject"}
		if svc.extra != "" {
			opts = append(opts, svc.extra)
		}
		for _, o := range opts {
			if err := m.cmd(ctx, "postconf", "-P", svc.name+"/inet/"+o); err != nil {
				return err
			}
		}
	}
	// Dovecot: eigene, vollständige Konfiguration (Original wird einmal gesichert)
	conf := m.p("/etc/dovecot/dovecot.conf")
	if _, err := os.Stat(conf + ".hserv-orig"); errors.Is(err, os.ErrNotExist) {
		if b, err := os.ReadFile(conf); err == nil {
			_ = os.WriteFile(conf+".hserv-orig", b, 0o644)
		}
	}
	dh := ""
	if _, err := os.Stat(m.p("/usr/share/dovecot/dh.pem")); err == nil {
		dh = "/usr/share/dovecot/dh.pem"
	}
	tpl := dovecot24
	if ver == "2.3" {
		tpl = dovecot23
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, map[string]any{"UID": uid, "GID": gid, "Cert": crt, "Key": key, "DH": dh, "Users": UsersFile, "Hostname": host}); err != nil {
		return err
	}
	if err := os.WriteFile(conf, buf.Bytes(), 0o644); err != nil {
		return err
	}
	// Rspamd: DKIM-Signatur
	if err := os.MkdirAll(m.p("/etc/rspamd/local.d"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(m.p("/etc/rspamd/local.d/dkim_signing.conf"), []byte(dkimConf), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(m.p("/etc/rspamd/local.d/milter_headers.conf"), []byte(milterHeaders), 0o644); err != nil {
		return err
	}
	return os.MkdirAll(m.p(DKIMDir), 0o750)
}

// --- Dateien erzeugen und aktivieren ----------------------------------------

func writeMap(path string, lines []string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	sort.Strings(lines)
	data := "# Verwaltet von hAI.SERV\n" + strings.Join(lines, "\n")
	if len(lines) > 0 {
		data += "\n"
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(data), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *Manager) render(s State) error {
	if err := os.MkdirAll(m.p(MapDir), 0o755); err != nil {
		return err
	}
	var doms, boxes, aliases, senders, users []string
	for d := range s.Domains {
		doms = append(doms, d+" OK")
	}
	for a, b := range s.Mailboxes {
		_, d, _ := ParseAddress(a)
		local := strings.TrimSuffix(a, "@"+d)
		boxes = append(boxes, a+" "+d+"/"+local+"/Maildir/")
		senders = append(senders, a+" "+a)
		extra := ""
		if b.QuotaMB > 0 {
			extra = fmt.Sprintf("userdb_quota_rule=*:storage=%dM userdb_quota_storage_size=%dM", b.QuotaMB, b.QuotaMB)
		}
		users = append(users, fmt.Sprintf("%s:{BLF-CRYPT}%s::::::%s", a, b.Hash, extra))
	}
	for src, al := range s.Aliases {
		aliases = append(aliases, src+" "+strings.Join(al.Targets, ","))
		// Wer ein Zielpostfach hier hat, darf mit der Alias-Adresse senden.
		var owners []string
		for _, t := range al.Targets {
			if _, ok := s.Mailboxes[t]; ok {
				owners = append(owners, t)
			}
		}
		if len(owners) > 0 {
			senders = append(senders, src+" "+strings.Join(owners, ","))
		}
	}
	for name, lines := range map[string][]string{"vdomains": doms, "vmailbox": boxes, "valias": aliases, "vsenders": senders} {
		if err := writeMap(m.p(MapDir+"/"+name), lines); err != nil {
			return err
		}
	}
	return writeMap(m.p(UsersFile), users)
}

func (m *Manager) activate(ctx context.Context) error {
	for _, n := range []string{"vdomains", "vmailbox", "valias", "vsenders"} {
		if err := m.cmd(ctx, "postmap", "hash:"+MapDir+"/"+n); err != nil {
			return err
		}
	}
	// Benutzerdatei nur für root und die Gruppe dovecot lesbar.
	if err := m.cmd(ctx, "chown", "root:dovecot", UsersFile); err != nil {
		return err
	}
	if err := os.Chmod(m.p(UsersFile), 0o640); err != nil {
		return err
	}
	if err := m.cmd(ctx, "postfix", "check"); err != nil {
		return fmt.Errorf("Postfix-Prüfung: %w", err)
	}
	if err := m.cmd(ctx, "doveconf", "-n"); err != nil {
		return fmt.Errorf("Dovecot-Prüfung: %w", err)
	}
	if m.systemd() {
		for _, s := range []string{"postfix", "dovecot"} {
			if err := m.cmd(ctx, "systemctl", "reload-or-restart", s); err != nil {
				return err
			}
		}
		return m.cmd(ctx, "systemctl", "reload-or-restart", "rspamd")
	}
	// Ohne systemd (z. B. Container): laufende Dienste neu laden, sonst starten.
	if m.cmd(ctx, "postfix", "status") == nil {
		if err := m.cmd(ctx, "postfix", "reload"); err != nil {
			return err
		}
	} else if err := m.cmd(ctx, "sh", "-c", "postfix start </dev/null >/dev/null 2>&1"); err != nil {
		return err
	}
	if m.cmd(ctx, "doveadm", "reload") != nil {
		// Ausgabe umleiten, sonst wartet der Runner auf die offene Pipe des Daemons.
		return m.cmd(ctx, "sh", "-c", "dovecot </dev/null >/dev/null 2>&1")
	}
	return nil
}

// commit schreibt Zustand und Dateien und aktiviert sie. Bei einem Fehler wird
// der vorherige Zustand wiederhergestellt.
func (m *Manager) commit(ctx context.Context, old, s State) error {
	if err := m.render(s); err != nil {
		return err
	}
	if err := m.activate(ctx); err != nil {
		_ = m.render(old)
		_ = m.activate(context.Background())
		return err
	}
	return config.WriteJSON(m.p(m.StatePath), s, 0o640)
}

func clone(s State) State {
	c := State{Domains: map[string]Domain{}, Mailboxes: map[string]Mailbox{}, Aliases: map[string]Alias{}}
	for k, v := range s.Domains {
		c.Domains[k] = v
	}
	for k, v := range s.Mailboxes {
		c.Mailboxes[k] = v
	}
	for k, v := range s.Aliases {
		v.Targets = append([]string{}, v.Targets...)
		c.Aliases[k] = v
	}
	return c
}

// --- Domains ----------------------------------------------------------------

// EnableDomain schaltet Mail für eine Domain ein und erzeugt den DKIM-Schlüssel.
func (m *Manager) EnableDomain(ctx context.Context, name string) (Domain, error) {
	// Sites vor dem eigenen Lock abfragen (gleiche Lock-Reihenfolge wie Delete → InUse).
	if m.Sites != nil {
		s, err := m.Sites.Get(name)
		if err != nil || s.Parent != "" {
			return Domain{}, ErrNoSite
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return Domain{}, err
	}
	if _, ok := s.Domains[name]; ok {
		return Domain{}, ErrDomainExists
	}
	if len(s.Domains) == 0 {
		if err := m.setup(ctx); err != nil {
			return Domain{}, err
		}
	}
	pub, err := m.dkimKey(ctx, name)
	if err != nil {
		return Domain{}, err
	}
	d := Domain{Name: name, DKIMPublic: pub, Created: m.now().UTC()}
	old := clone(s)
	s.Domains[name] = d
	if err := m.commit(ctx, old, s); err != nil {
		return Domain{}, err
	}
	return d, nil
}

func (m *Manager) dkimKey(ctx context.Context, domain string) (string, error) {
	path := m.p(fmt.Sprintf("%s/%s.%s.key", DKIMDir, domain, Selector))
	var key *rsa.PrivateKey
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return "", errors.New("DKIM-Schlüssel beschädigt")
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return "", err
		}
		key = k.(*rsa.PrivateKey)
	} else {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return "", err
		}
		der, _ := x509.MarshalPKCS8PrivateKey(key)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o640); err != nil {
			return "", err
		}
		if _, err := user.LookupGroup("_rspamd"); err == nil {
			_ = m.cmd(ctx, "chown", "root:_rspamd", filepath.Join(DKIMDir, filepath.Base(path)))
			_ = m.cmd(ctx, "chown", "root:_rspamd", DKIMDir)
		}
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// DisableDomain schaltet Mail für eine Domain ab (nur ohne Postfächer/Aliase).
func (m *Manager) DisableDomain(ctx context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	if _, ok := s.Domains[name]; !ok {
		return ErrNotMailDomain
	}
	for a := range s.Mailboxes {
		if strings.HasSuffix(a, "@"+name) {
			return ErrDomainInUse
		}
	}
	for a := range s.Aliases {
		if strings.HasSuffix(a, "@"+name) {
			return ErrDomainInUse
		}
	}
	old := clone(s)
	delete(s.Domains, name)
	if err := m.commit(ctx, old, s); err != nil {
		return err
	}
	_ = os.Remove(m.p(fmt.Sprintf("%s/%s.%s.key", DKIMDir, name, Selector)))
	return nil
}

// Record ist ein empfohlener DNS-Eintrag.
type Record struct {
	Name, Type, Value string
}

// DNSRecords liefert die Einträge, die für die Domain gesetzt werden sollten.
func (m *Manager) DNSRecords(name string) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return nil, err
	}
	d, ok := s.Domains[name]
	if !ok {
		return nil, ErrNotMailDomain
	}
	host, err := m.hostname()
	if err != nil {
		return nil, err
	}
	return []Record{
		{name, "MX", "10 " + host + "."},
		{name, "TXT", "v=spf1 mx -all"},
		{Selector + "._domainkey." + name, "TXT", "v=DKIM1; k=rsa; p=" + d.DKIMPublic},
		{"_dmarc." + name, "TXT", "v=DMARC1; p=quarantine; adkim=s; aspf=s"},
		{"autoconfig." + name, "CNAME", host + "."},
	}, nil
}

// --- Postfächer -------------------------------------------------------------

// List liefert den Zustand (ohne Passwort-Hashes).
func (m *Manager) List() (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	for k, b := range s.Mailboxes {
		b.Hash = ""
		s.Mailboxes[k] = b
	}
	return s, err
}

func hash(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(b), err
}

func checkQuota(q int) error {
	if q < 0 || q > 102400 {
		return ErrBadQuota
	}
	return nil
}

// AddMailbox legt ein Postfach an. Ist pw leer, wird eines erzeugt und zurückgegeben.
func (m *Manager) AddMailbox(ctx context.Context, addr, pw string, quotaMB int) (string, error) {
	local, dom, err := ParseAddress(addr)
	if err != nil {
		return "", err
	}
	addr = local + "@" + dom
	if err := checkQuota(quotaMB); err != nil {
		return "", err
	}
	if pw == "" {
		if pw, err = NewPassword(); err != nil {
			return "", err
		}
	} else if err := checkPassword(pw); err != nil {
		return "", err
	}
	h, err := hash(pw)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return "", err
	}
	if _, ok := s.Domains[dom]; !ok {
		return "", ErrNotMailDomain
	}
	if _, ok := s.Mailboxes[addr]; ok {
		return "", ErrExists
	}
	if _, ok := s.Aliases[addr]; ok {
		return "", ErrExists
	}
	old := clone(s)
	s.Mailboxes[addr] = Mailbox{Address: addr, Hash: h, QuotaMB: quotaMB, Created: m.now().UTC()}
	return pw, m.commit(ctx, old, s)
}

// SetPassword setzt ein neues Passwort (leer = zufällig).
func (m *Manager) SetPassword(ctx context.Context, addr, pw string) (string, error) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	var err error
	if pw == "" {
		if pw, err = NewPassword(); err != nil {
			return "", err
		}
	} else if err := checkPassword(pw); err != nil {
		return "", err
	}
	h, err := hash(pw)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return "", err
	}
	b, ok := s.Mailboxes[addr]
	if !ok {
		return "", ErrNotFound
	}
	old := clone(s)
	b.Hash = h
	s.Mailboxes[addr] = b
	return pw, m.commit(ctx, old, s)
}

// SetQuota ändert die Quota eines Postfachs.
func (m *Manager) SetQuota(ctx context.Context, addr string, quotaMB int) error {
	if err := checkQuota(quotaMB); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	b, ok := s.Mailboxes[addr]
	if !ok {
		return ErrNotFound
	}
	old := clone(s)
	b.QuotaMB = quotaMB
	s.Mailboxes[addr] = b
	return m.commit(ctx, old, s)
}

// DeleteMailbox löscht ein Postfach; die Mails werden vorher gesichert.
func (m *Manager) DeleteMailbox(ctx context.Context, addr string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return "", err
	}
	if _, ok := s.Mailboxes[addr]; !ok {
		return "", ErrNotFound
	}
	old := clone(s)
	delete(s.Mailboxes, addr)
	if err := m.commit(ctx, old, s); err != nil {
		return "", err
	}
	local, dom, _ := ParseAddress(addr)
	dir := VMail + "/" + dom + "/" + local
	archive := ""
	if _, err := os.Stat(m.p(dir)); err == nil {
		if err := os.MkdirAll(m.p("/var/lib/hserv/trash"), 0o700); err != nil {
			return "", err
		}
		archive = fmt.Sprintf("/var/lib/hserv/trash/mail-%s-%s.tar.gz", addr, m.now().UTC().Format("20060102-150405"))
		if err := m.cmd(ctx, "tar", "-czf", archive, "-C", VMail+"/"+dom, local); err != nil {
			return "", err
		}
		if err := os.RemoveAll(m.p(dir)); err != nil {
			return "", err
		}
	}
	return archive, nil
}

// --- Weiterleitungen --------------------------------------------------------

// SetAlias legt eine Weiterleitung an oder ersetzt ihre Ziele.
func (m *Manager) SetAlias(ctx context.Context, src string, targets []string) error {
	local, dom, err := ParseAddress(src)
	if err != nil {
		return err
	}
	src = local + "@" + dom
	if len(targets) == 0 || len(targets) > 50 {
		return errors.New("1 bis 50 Ziele angeben")
	}
	var clean []string
	for _, t := range targets {
		l, d, err := ParseAddress(t)
		if err != nil {
			return fmt.Errorf("Ziel %q: %w", t, err)
		}
		if l+"@"+d == src {
			return errors.New("Weiterleitung auf sich selbst")
		}
		clean = append(clean, l+"@"+d)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	if _, ok := s.Domains[dom]; !ok {
		return ErrNotMailDomain
	}
	if _, ok := s.Mailboxes[src]; ok {
		return ErrExists
	}
	old := clone(s)
	created := m.now().UTC()
	if a, ok := s.Aliases[src]; ok {
		created = a.Created
	}
	s.Aliases[src] = Alias{Source: src, Targets: clean, Created: created}
	return m.commit(ctx, old, s)
}

// DeleteAlias löscht eine Weiterleitung.
func (m *Manager) DeleteAlias(ctx context.Context, src string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	if _, ok := s.Aliases[src]; !ok {
		return ErrNotFound
	}
	old := clone(s)
	delete(s.Aliases, src)
	return m.commit(ctx, old, s)
}

// InUse liefert einen Fehler, solange Mail für die Domain eingeschaltet ist.
// Der Sites-Manager ruft das vor dem Löschen einer Domain auf.
func (m *Manager) InUse(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	if _, ok := s.Domains[name]; ok {
		return ErrMailEnabled
	}
	return nil
}

// RefreshTLS übernimmt ein neues Panel-Zertifikat für Postfix und Dovecot und
// lädt beide neu. Ohne eingerichtete Maildomain passiert nichts.
func (m *Manager) RefreshTLS(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.load()
	if err != nil || len(s.Domains) == 0 {
		return err
	}
	host, err := m.hostname()
	if err != nil {
		return err
	}
	if _, _, err := m.ensureTLS(host); err != nil {
		return err
	}
	if m.systemd() {
		for _, svc := range []string{"postfix", "dovecot"} {
			if err := m.cmd(ctx, "systemctl", "reload-or-restart", svc); err != nil {
				return err
			}
		}
		return nil
	}
	if err := m.cmd(ctx, "postfix", "reload"); err != nil {
		return err
	}
	return m.cmd(ctx, "doveadm", "reload")
}
