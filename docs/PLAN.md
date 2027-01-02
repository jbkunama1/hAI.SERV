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

## 1b. Ist-Stand Daniels Plesk-Instanz (sshmail, gelesen am 29.12.2026)

| Bereich | Befund | Folge für hAI.SERV |
|---|---|---|
| System | Plesk Obsidian 18.0.82, Ubuntu 18.04 (TuxCare ELS), 4 CPU, 8 GB RAM, 100 GB | Zielsystem neu: Debian 13 / Ubuntu 24.04 |
| Webserver | nur Apache aktiv, nginx aus; PHP-FPM 7.3/7.4 von Plesk | nginx + aktuelles PHP-FPM, Import alter PHP-Sites prüfen |
| Domains | 4 Domains (2 mit Hosting, 2 ohne), 4 Subdomains, keine Aliase | Größenordnung klein → SQLite reicht locker |
| Mail | 15 Postfächer, Postfix + Dovecot (virtuell), SpamAssassin, Milter, Sieve (4190), Horde-Webmail | Mail ist der Kern; Migrations-Import der Postfächer (imapsync) einplanen |
| SSL | 7 Zertifikate, Let's Encrypt, SSL It! | ACME-Modul, Import vorhandener Zertifikate |
| Datenbanken | MySQL/MariaDB lokal (3306 nur localhost); PostgreSQL eingetragen, aber nicht installiert | MariaDB Pflicht, PostgreSQL optional |
| DNS | BIND aus, 0 Zonen in Plesk – DNS läuft extern | passt zur Entscheidung „DNS-Dienst frei wählbar“ |
| Sicherheit | Fail2ban aus, Plesk-Firewall-Extension, Imunify360, Premium AV, Watchdog | Fail2ban + nftables standardmäßig an |
| Backups | keine geplanten Plesk-Backups | Backup-Modul früher einplanen |
| Extras | Git, Node.js, Laravel, Grafana/Monitoring, SSH-Terminal, Composer | später als Module, nicht v1.0 |

Daraus neu: **Sprint 6b „Plesk-Import“** – Domains, Postfächer (imapsync), Datenbanken (Dump) und Zertifikate von sshmail übernehmen.

## 2. Abgrenzung v1.0

Drin: Domains, Subdomains, Aliase, Weiterleitungen, PHP-FPM, SSL, Mail komplett, MariaDB/PostgreSQL, Benutzer/Rollen, Backups.
Nicht drin: Windows, Apache, Reseller-Abrechnung, WordPress-Toolkit, Docker-Verwaltung, Lizenzsystem, FTP (nur SFTP).

## 3. Technikentscheidungen

| Thema | Wahl | Grund |
|---|---|---|
| Backend | Go (eine statische Binary) | einfach zu installieren, schnell, sicher |
| UI | SvelteKit, statisch eingebettet in die Binary | keine Node-Laufzeit auf dem Server |
| Zustand | JSON-Dateien je Modul, atomar geschrieben, nur der Agent schreibt | kein extra DB-Dienst, reicht für die Größenordnung (siehe Entscheidung 5) |
| Webserver | nginx + PHP-FPM je Site mit eigenem Systemnutzer | Isolation, Standard |
| Mail | Postfix + Dovecot (virtuelle Nutzer aus erzeugten Map- und passwd-Dateien) + Rspamd (DKIM, Spam) + SnappyMail | schlank, Standard, Webmail ohne Datenbank |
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

0. Zustand der Domains liegt vorerst in `/var/lib/hserv/sites.json` (atomar geschrieben, nur der Agent schreibt). Der Umstieg auf SQLite folgt mit dem Mail-Sprint, wenn viele Datensätze dazukommen.

1. DNS: In hAI.SERV frei wählbar. Umsetzung über eine gemeinsame `DNSProvider`-Schnittstelle (Zonen, Records, ACME-DNS-01).
2. Rollen: v1.0 nur Admin. Das Datenmodell hat aber schon `owner` und Rollen, damit Kunden später ohne Umbau kommen.
3. Sync zwischen Instanzen (später): Kopplung per mTLS, Abgleich von Domains, DNS-Zonen, Mailkonten und Zertifikaten als versioniertes Event-Log. Modi „Spiegel“ (Standby) und „Verteilt“ (jede Domain gehört genau einer Instanz). Ab Sprint 1 bekommt jede Instanz eine `instance_id`, jede Änderung landet im `audit_log`.
4. Lizenz: MIT.

## 9. Entscheidungen Sprint 6 (01.01.2027)

5. Kein Umstieg auf SQLite: Der Zustand bleibt in JSON-Dateien, Postfix und Dovecot lesen daraus erzeugte Hash-Maps und eine passwd-Datei. Vorteil: keine SQL-Anbindung in Postfix/Dovecot, einfach prüfbar, Rollback durch Neuschreiben. Bei deutlich mehr Datensätzen wird neu entschieden.
6. Grundsatz: Plesk wird funktional nachgebaut, nicht mit denselben Programmen. Für jede Komponente werden Alternativen geprüft und die schlankere bei gleicher Qualität gewählt.
7. Webmail: SnappyMail statt Roundcube (keine Datenbank, klein, PGP und Sieve eingebaut). Kandidat für später: Golub (Go, ohne PHP).
8. Domains mit eingeschalteter Mail lassen sich nicht löschen; erst Postfächer löschen und Mail ausschalten.

## 10. Sprint 6a (02.01.2027)

9. Webmail SnappyMail 3.3.3, fest mit SHA256 hinterlegt, unter https://<hostname>/. Der Webmail-vhost übernimmt Port 80 des Hostnamens inklusive ACME-Prüfung.
10. Mail und Webmail nutzen das Panel-Zertifikat; nach jeder Erneuerung wird es automatisch übernommen und Postfix, Dovecot und nginx werden neu geladen.
11. Später: webmail.<domain> je Domain (braucht Zertifikat mit mehreren Namen).

