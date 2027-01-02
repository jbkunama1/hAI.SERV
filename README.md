<div align="center">

# 🦈 hAI.SERV

**Schlankes, sicheres Hosting-Panel für Debian & Ubuntu – inspiriert von Plesk, ohne Ballast.**

[![CI](https://img.shields.io/github/actions/workflow/status/jbkunama1/hAI.SERV/ci.yml?branch=main&style=for-the-badge&label=CI&logo=githubactions&logoColor=white)](https://github.com/jbkunama1/hAI.SERV/actions/workflows/ci.yml)
![Status](https://img.shields.io/badge/status-sprint%206-orange?style=for-the-badge)
![Debian](https://img.shields.io/badge/Debian-12%20%7C%2013-A81D33?style=for-the-badge&logo=debian&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-24.04%20LTS-E95420?style=for-the-badge&logo=ubuntu&logoColor=white)
![Go](https://img.shields.io/badge/Backend-Go-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![Svelte](https://img.shields.io/badge/UI-SvelteKit-FF3E00?style=for-the-badge&logo=svelte&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-22c55e?style=for-the-badge)

![nginx](https://img.shields.io/badge/nginx-009639?logo=nginx&logoColor=white)
![Postfix](https://img.shields.io/badge/Postfix-mail-blue)
![Dovecot](https://img.shields.io/badge/Dovecot-IMAP-6f42c1)
![Rspamd](https://img.shields.io/badge/Rspamd-antispam-red)
![MariaDB](https://img.shields.io/badge/MariaDB-003545?logo=mariadb&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?logo=postgresql&logoColor=white)
![Let's Encrypt](https://img.shields.io/badge/Let's%20Encrypt-003A70?logo=letsencrypt&logoColor=white)

</div>

---

## ✨ Was hAI.SERV kann (Ziel v1.0)

| Bereich | Funktionen |
|---|---|
| 🌐 **Domains** | Domains anlegen, löschen, Subdomains, Aliase, Weiterleitungen, PHP-Version je Site |
| 📬 **Mail** | Postfächer, Aliase, Weiterleitungen, Quota, DKIM/SPF/DMARC, Rspamd, Webmail (SnappyMail), Autoconfig |
| 🔒 **SSL** | Let's Encrypt automatisch (HTTP-01 & DNS-01 via Cloudflare), Wildcards, eigene Zertifikate, Auto-Renew |
| 🗄️ **Datenbanken** | MariaDB & PostgreSQL: DBs und Nutzer anlegen, Passwörter, Rechte, Dump/Restore |
| 🛡️ **Sicherheit** | 2FA, Fail2ban, nftables, Rollen (Admin/Kunde), Audit-Log, keine Root-Web-Prozesse |
| ⚙️ **Setup** | Ein Befehl: `curl … | bash` → geführter Setup-Assistent im Terminal und im Browser |

## 🏗️ Architektur

```mermaid
flowchart LR
  B[🖥️ Browser<br/>SvelteKit UI] -->|HTTPS :8443| P[🔐 hserv-panel<br/>Go API, ohne root]
  C[⌨️ hserv CLI] --> P
  P -->|Unix-Socket, signierte Jobs| A[🛠️ hserv-agent<br/>root, Whitelist-Aktionen]
  P --- DB[(JSON-Zustand<br/>atomar)]
  A --> N[nginx + PHP-FPM]
  A --> M[Postfix · Dovecot · Rspamd]
  A --> S[ACME / Zertifikate]
  A --> D[MariaDB · PostgreSQL]
  A --> F[nftables · Fail2ban]
```

Das Prinzip stammt von Plesk: Das Panel stellt **keine eigenen Dienste** bereit, sondern steuert Standard-Software. Panel (ohne Rechte) und Agent (root, nur feste Aktionen) sind strikt getrennt.

## 🚀 Installation

```bash
curl -fsSL https://raw.githubusercontent.com/jbkunama1/hAI.SERV/main/install.sh | sudo bash
sudo hserv setup
```

| Schritt | Was passiert |
|---|---|
| 🔎 Prüfen | root, Debian 12/13 oder Ubuntu 24.04, amd64/arm64, kein Plesk auf dem Server |
| 📥 Laden | Release von GitHub, Prüfsumme (SHA-256) wird kontrolliert |
| 👤 Einrichten | Systembenutzer `hserv`, `/etc/hserv` und `/var/lib/hserv` mit Rechten 0750 |
| ⚙️ Dienste | `hserv-agent` und `hserv` per systemd, starten nach Neustart automatisch |
| 🧙 `hserv setup` | Hostname, Admin-E-Mail, Admin-Konto (Passwort verdeckt, Argon2id), Komponenten, DNS-Dienst |

Ohne Rückfragen (z. B. für Automatisierung):

```bash
sudo hserv setup --non-interactive --hostname server.example.de --email admin@example.de \
  --admin daniel --password-file /root/pw.txt --components web,mail,mariadb --dns extern
```

## 🔐 Anmeldung am Panel

1. `https://<hostname>:8443` öffnen (bis zum SSL-Sprint mit selbstsigniertem Zertifikat).
2. Benutzername und Passwort aus `hserv setup` eingeben.
3. Beim ersten Login die Zwei-Faktor-Anmeldung mit einer Authenticator-App einrichten.
4. Ab dann: Passwort + 6-stelliger Code.

| Schutz | Umsetzung |
|---|---|
| 🔑 Passwort | Argon2id, gleiche Antwortzeit auch bei unbekannten Benutzern |
| 📱 2FA | TOTP (RFC 6238), Pflicht, jeder Code nur einmal gültig |
| 🚫 Fehlversuche | 5 Fehler je IP oder Benutzer → 15 Minuten Sperre |
| 🍪 Sitzung | `__Host-`Cookie, Secure, HttpOnly, SameSite=Strict, 30 Min. Leerlauf, max. 12 h |
| 🛡️ Formulare | CSRF-Token und Origin-Prüfung |
| 🔒 TLS | nur HTTPS, mind. TLS 1.2, HSTS, strenge CSP |

Handy verloren? `sudo hserv admin reset-2fa` setzt die Zwei-Faktor-Anmeldung zurück.

## 🌐 Domains und Subdomains

Im Panel unter **Domains** oder per Kommandozeile:

```bash
hserv domain add example.de                     # Domain (inkl. www.)
hserv domain add blog.example.de --sub-of example.de
hserv domain list
hserv domain delete example.de --cascade        # mit Subdomains
```

| Baustein | Je Domain |
|---|---|
| 👤 Systembenutzer | eigener Benutzer `w_<domain>_<hash>`, ohne Login-Shell |
| 📁 Verzeichnisse | `/var/www/<domain>/{htdocs,logs,tmp}`, Subdomains unter `subdomains/<name>/htdocs` |
| 🐘 PHP-FPM | eigener Pool, läuft als Site-Benutzer, `open_basedir`, gefährliche Funktionen gesperrt |
| 🌍 nginx | eigener Eintrag, versteckte Dateien gesperrt, Let's-Encrypt-Pfad vorbereitet |
| ✅ Prüfung | `nginx -t` und `php-fpm -t` vor jedem Neuladen, bei Fehlern wird alles zurückgenommen |
| 🗑️ Löschen | Bestätigung per Namenseingabe, Dateien vorher als `.tar.gz` nach `/var/lib/hserv/trash` |

## 🔒 SSL mit Let's Encrypt

```bash
hserv ssl issue example.de      # Domain (+ www) auf HTTPS umstellen
hserv ssl panel                 # echtes Zertifikat fürs Panel
```

| Was | Wie |
|---|---|
| 📜 Ausstellung | ACME (RFC 8555) mit HTTP-01 über `/var/lib/hserv-acme`, Zertifikate ECDSA P-256 |
| 🔁 Verlängerung | Agent prüft zweimal täglich, verlängert 30 Tage vor Ablauf – Sites und Panel |
| 🌍 nginx | HTTP → HTTPS-Weiterleitung, TLS 1.2/1.3, HSTS; bei Fehler bleibt die alte Konfiguration |
| 🖥️ Panel | übernimmt das neue Zertifikat ohne Neustart |
| 🔑 Schlüssel | `/etc/hserv/ssl/<domain>/privkey.pem` mit 0600 |

Im Panel genügt ein Klick auf **SSL aktivieren** in der Domainliste. Wildcard-Zertifikate per DNS-01 folgen mit der DNS-Verwaltung.

## 🗄️ Datenbanken

```bash
hserv db add shop --site example.de                 # MariaDB, Zufallspasswort
hserv db add app --engine postgresql
hserv db passwd shop                                # neues Passwort
hserv db delete shop                                # erst sichern, dann löschen
```

| Schutz | Umsetzung |
|---|---|
| ✍️ Namen | `[a-z][a-z0-9_]{2,31}`, Systemnamen wie `mysql` oder `postgres` gesperrt |
| 🔑 Passwörter | 24 Zeichen zufällig oder eigenes (16–128 Zeichen, ohne Anführungszeichen); werden nirgends gespeichert und nur einmal angezeigt |
| 🔐 Rechte | Benutzer sieht nur seine eigene Datenbank, Zugriff nur über localhost |
| 🧯 Löschen | Dump nach `/var/lib/hserv/trash` – schlägt er fehl, wird nichts gelöscht |

## 📬 E-Mail

Postfix (SMTP), Dovecot (IMAP/POP3, LMTP, Quota, Sieve) und Rspamd (Spamfilter, DKIM-Signatur). Alles im Panel unter **E-Mail** oder per CLI:

```bash
hserv mail enable example.de                        # Mail einschalten, DKIM-Schlüssel erzeugen
hserv mail dns example.de                           # MX, SPF, DKIM, DMARC, Autoconfig zum Eintragen
hserv mail box add info@example.de --quota 1024     # Postfach, Zufallspasswort
hserv mail box passwd info@example.de               # neues Passwort
hserv mail box quota info@example.de --quota 2048
hserv mail alias set kontakt@example.de info@example.de extern@example.org
hserv mail box delete info@example.de               # erst archivieren, dann löschen
hserv mail disable example.de
```

| Schutz | Umsetzung |
|---|---|
| 🔑 Passwörter | nur als bcrypt-Hash gespeichert, einmal angezeigt |
| ✉️ Versand | nur nach Anmeldung (Port 587 STARTTLS / 465 TLS), nur mit eigener Adresse oder eigenem Alias |
| ✍️ DKIM | RSA 2048, Selektor `hserv`, Signatur durch Rspamd |
| 🧯 Änderungen | `postfix check` und `doveconf` vor jedem Neuladen, bei Fehler Rollback |
| 🗑️ Löschen | Postfach als `.tar.gz` nach `/var/lib/hserv/trash`; Domains mit aktiver Mail lassen sich nicht löschen |

### 🌍 Webmail (SnappyMail)

```bash
hserv webmail install     # SnappyMail 3.3.3 laden (SHA256 geprüft) und einrichten
hserv webmail status
hserv webmail remove      # abschalten, Einstellungen bleiben erhalten
```

Erreichbar unter `https://<hostname>/` (Zertifikat des Panels bzw. selbstsigniert), Anmeldung mit E-Mail-Adresse und Postfach-Passwort. SnappyMail statt Roundcube: keine Datenbank, klein, PGP und Sieve-Filter eingebaut. Code schreibgeschützt unter `/usr/share/hserv-webmail`, Daten unter `/var/lib/hserv-webmail`, eigener PHP-Pool als Benutzer `hserv-webmail`, Admin-Oberfläche von SnappyMail abgeschaltet.

## 🗺️ Roadmap

| Phase | Inhalt | Status |
|---|---|---|
| 0 | Analyse Plesk, Architektur, Plan | ✅ |
| 1 | CI, Go-Grundgerüst, root-Agent mit Unix-Socket | ✅ |
| 2 | Installer, Setup-Assistent, Login + 2FA, TLS | ✅ |
| 3 | Domains & Subdomains (nginx, PHP-FPM, Systemnutzer) | ✅ |
| 4 | SSL mit Let's Encrypt | ✅ |
| 5 | Datenbanken | ✅ |
| 6 | Mailserver (Postfix, Dovecot, Rspamd, DKIM) | ✅ |
| 6a | Webmail SnappyMail | ✅ |
| 6b | Umzug von Plesk ([Plan](docs/IMPORT-PLESK.md)) | 📝 geplant |
| 7 | Backups, Monitoring, Updates | ⏳ |
| 8 | DNS-Dienst frei wählbar, eigener Nameserver | ⏳ |
| 9 | Rollen & Sync zwischen Instanzen | 💡 |

➡️ Details: [docs/PLAN.md](docs/PLAN.md)

---
<div align="center">Made with ❤️ in Pfinztal · Teil der hAI-Familie 🦈</div>

## 🧑‍💻 Entwicklung

```bash
go test -race ./...                 # Tests
go run ./cmd/hserv-agent serve -socket /tmp/hserv.sock -instance-file /tmp/hserv-id &
go run ./cmd/hserv-agent ping -socket /tmp/hserv.sock   # → pong
go run ./cmd/hserv status -socket /tmp/hserv.sock
```

| Baustein | Pfad | Aufgabe |
|---|---|---|
| 🛠️ Agent | `cmd/hserv-agent`, `internal/agent` | root, nur registrierte Aktionen, prüft Aufrufer per `SO_PEERCRED` |
| 🔐 Panel/CLI | `cmd/hserv` | ohne root, `/healthz`, `status` |
| 📨 Protokoll | `internal/protocol` | JSON, max. 64 KB, unbekannte Felder verboten |
| ✅ Validierung | `internal/validate` | Domain- und Aktionsnamen |
| 🆔 Instanz | `internal/instance` | `instance_id` für den späteren Sync |
| ⚙️ systemd | `packaging/systemd` | Units mit Härtung |
