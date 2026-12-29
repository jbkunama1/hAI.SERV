# hAI.SERV – Analyse & Projektplan

## 1. Analyse: Wie Plesk aufgebaut ist

| Schicht | Plesk | Bedeutung für uns |
|---|---|---|
| Frontend | `sw-cp-server` (eigenes nginx, Port 8443) + `sw-engine` (eigenes PHP) | Panel läuft getrennt vom Kunden-Webserver |
| Kern | `/usr/local/psa`, Backend-Utilities mit root-Rechten | Trennung GUI ↔ privilegierte Aktionen |
| Zustand | MariaDB-Datenbank `psa` (Domains, Nutzer, IPs …) | Eine Quelle der Wahrheit, Configs werden daraus erzeugt |
| Dienste | nginx + Apache, Postfix, Dovecot, BIND, MariaDB/PostgreSQL, ProFTPD, Fail2ban, ModSecurity | Plesk steuert nur Fremdsoftware |
| Schnittstellen | GUI, CLI (`plesk bin …`), XML-API, REST-API | Alles läuft über dieselbe Kernlogik |
| Dateien | `/var/www/vhosts/<domain>/httpdocs`, `/var/www/vhosts/system/<domain>/conf` | Klare Struktur je Domain |
| Erweiterungen | Let's Encrypt, Git, WP Toolkit … | Später als Module |

Kernerkenntnis: Plesk ist ein **Konfigurationsgenerator mit Datenbank**. Aus dem Zustand in der DB werden Konfigurationsdateien aus Vorlagen erzeugt, geprüft (`nginx -t`, `postfix check`) und die Dienste neu geladen.

## 2. Abgrenzung v1.0

Drin: Domains, Subdomains, Aliase, Weiterleitungen, PHP-FPM, SSL, Mail komplett, MariaDB/PostgreSQL, Benutzer/Rollen, Backups.
Nicht drin: Windows, Apache, Reseller-Abrechnung, WordPress-Toolkit, Docker-Verwaltung, Lizenzsystem, FTP (nur SFTP).

## 3. Technikentscheidungen

| Thema | Wahl | Grund |
|---|---|---|
| Backend | Go (eine statische Binary) | einfach zu installieren, schnell, sicher |
| UI | SvelteKit, statisch eingebettet in die Binary | keine Node-Laufzeit auf dem Server |
| Zustand | SQLite (WAL) | kein extra DB-Dienst fürs Panel |
| Webserver | nginx + PHP-FPM je Site mit eigenem Systemnutzer | Isolation, Standard |
| Mail | Postfix + Dovecot (virtuelle Nutzer aus SQLite) + Rspamd (DKIM, Spam) + Roundcube | moderner Standard |
| SSL | ACME über `lego` als Bibliothek, DNS-01 über den gewählten DNS-Dienst | Wildcards, kein Port-80-Zwang |
| DNS | Provider-Modell, im Panel je Instanz und Domain wählbar (eigener Nameserver mit PowerDNS, Cloudflare, IONOS, weitere als Plugin) | Daniel legt den DNS-Dienst selbst in hAI.SERV fest |
| Firewall | nftables + Fail2ban | Debian-Standard |

## 4. Sicherheitskonzept

1. Panel läuft als Nutzer `hserv` ohne root. Nur der Agent ist root.
2. Agent nimmt über Unix-Socket nur feste Aktionen an (`domain.create`, `mail.box.create` …), alle Parameter werden streng validiert (Domain-Regex, keine Shell-Aufrufe mit Strings).
3. Jede Änderung: Vorlage rendern → Syntax prüfen → atomar ersetzen → reload → bei Fehler Rollback.
4. Login mit Argon2id, TOTP-2FA Pflicht für Admin, Rate-Limit, Sessions mit SameSite/HttpOnly, CSRF-Token.
5. Geheimnisse (Cloudflare-Token, DB-Root) liegen in `/etc/hserv/secrets` (0600), werden im Setup verdeckt abgefragt, nie im Repo.
6. Audit-Log für jede Aktion, signierte Releases, automatische Sicherheitsupdates.

## 5. Setup-Prozess

```bash
curl -fsSL …/install.sh | sudo bash   # prüft OS, installiert Pakete, Binary, systemd-Units
sudo hserv setup                       # Hostname, FQDN, Admin-Konto, 2FA, Dienste (Mail ja/nein, PostgreSQL ja/nein)
```
Danach Panel unter `https://<hostname>:8443` mit Let's-Encrypt-Zertifikat. Alles startet nach Neustart automatisch.

## 6. Datenmodell (Kern)

`users`, `domains(id, name, parent_id, owner, php_version, docroot, ssl_mode)`, `mailboxes`, `mail_aliases`, `databases`, `db_users`, `certificates`, `jobs`, `audit_log`.

## 7. Roadmap mit ersten Schritten

| Sprint | Ziel | Fertig, wenn … |
|---|---|---|
| 1 | Repo, CI (GitHub Actions: Build, Tests, `govulncheck`), Go-Grundgerüst, Agent mit Socket | CI grün, `hserv-agent ping` antwortet |
| 2 | Installer + Setup-Assistent, Login + 2FA | frische Debian-12-VM: Install in < 5 Min, Login klappt |
| 3 | Domains & Subdomains anlegen/löschen | Site erreichbar, Löschen räumt alles weg |
| 4 | SSL | Zertifikat wird automatisch ausgestellt und erneuert |
| 5 | Datenbanken | DB + Nutzer anlegen, Dump herunterladen |
| 6 | Mail | Postfach anlegen, Mail senden/empfangen, DKIM gültig, mail-tester ≥ 9/10 |
| 7 | Backups, Monitoring, Updates | Restore einer Domain funktioniert |

Test-Umgebung: CI startet Debian-12- und Ubuntu-24.04-Container bzw. VMs für Integrationstests.

## 8. Entscheidungen (29.12.2026)

1. DNS: In hAI.SERV frei wählbar. Umsetzung über eine gemeinsame `DNSProvider`-Schnittstelle (Zonen, Records, ACME-DNS-01).
2. Rollen: v1.0 nur Admin. Das Datenmodell hat aber schon `owner` und Rollen, damit Kunden später ohne Umbau kommen.
3. Sync zwischen Instanzen (später): Kopplung per mTLS, Abgleich von Domains, DNS-Zonen, Mailkonten und Zertifikaten als versioniertes Event-Log. Modi „Spiegel“ (Standby) und „Verteilt“ (jede Domain gehört genau einer Instanz). Ab Sprint 1 bekommt jede Instanz eine `instance_id`, jede Änderung landet im `audit_log`.
4. Lizenz: MIT.

## 9. Offene Frage an Daniel

1. Darf ich deine Plesk-Instanz (nur lesend) ansehen, um Domainstruktur, Mail-Setup und genutzte Funktionen abzugleichen?
