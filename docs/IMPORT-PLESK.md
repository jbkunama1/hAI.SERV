# 📦 Sprint 6b – Umzug von Plesk (sshmail) nach hAI.SERV

Stand: 02.01.2027 · Quelle: sshmail (Plesk 18.0.82, Ubuntu 18.04, Dovecot 2.4.5), nur lesend geprüft.

## 1. Bestand auf sshmail

| Bereich | Bestand | Folgerung |
|---|---|---|
| 🌐 Domains | lienhard.tv (Hosting, 137 MB), mail.lienhard.tv (eigene Domain mit Hosting, Webmail-Ziel), demomarketing.de und nervbolle.de (nur Mail, kein Hosting) | hAI.SERV braucht **Maildomains ohne Website** |
| 📬 Postfächer | 11 mit Postfach: daniel, gerda, laura, marc, marina, moritz, paula, tom, zara @lienhard.tv, info@demomarketing.de, info@nervbolle.de | Maildir wie bei uns, direkt kopierbar |
| ↪️ Nur Weiterleitung | 4: business, info, rio, webmaster @lienhard.tv | werden Aliase |
| 🔀 Postfach + Weiterleitung | info@demomarketing.de, info@nervbolle.de, paula, tom, zara | hAI.SERV braucht **Weiterleitung mit Kopie** |
| 🏷️ Alias-Adressen | paulacat → paula; info@demomarketing.de und info@nervbolle.de je mehrere (1…5) | werden Aliase auf das Postfach |
| 💾 Mailmenge | 42 GB, davon marc 16 GB, laura 15 GB, daniel 7,8 GB, marina 2,5 GB | rsync mit Vorab-Kopie und kurzem Delta beim Umschalten |
| 🔑 Passwörter | 16 Einträge über `mail_auth_view` auslesbar | werden beim Import direkt als bcrypt gespeichert – **niemand braucht ein neues Passwort** |
| 🗄️ Datenbanken | nur Systemdatenbanken (psa, horde, phpmyadmin) | **kein DB-Import nötig** |
| 🔒 Zertifikate | Let's Encrypt für lienhard.tv, mail.lienhard.tv, demomarketing.de | werden **neu ausgestellt**, nicht kopiert |
| 🧭 DNS | extern | Daniel stellt um; hAI.SERV liefert die Einträge |

## 2. Ablauf

```mermaid
flowchart LR
  A[1. Inventur<br/>nur lesen] --> B[2. Probelauf<br/>zeigt Änderungen]
  B --> C[3. Anlegen<br/>Domains, Postfächer,<br/>Aliase, Passwörter]
  C --> D[4. Vorab-Kopie<br/>42 GB rsync]
  D --> E[5. Umschalten<br/>MX/A umstellen,<br/>Delta-rsync]
  E --> F[6. Abschluss<br/>Zertifikate, Prüfung,<br/>Plesk nur lesend]
```

| Schritt | Befehl | Was passiert | Dauer (geschätzt) |
|---|---|---|---|
| 1 | `hserv import plesk inventory --from sshmail` | liest per SSH Domains, Postfächer, Aliase, Weiterleitungen, Quotas, Größen → `/var/lib/hserv/import/plesk.json` (ohne Passwörter) | Minuten |
| 2 | `hserv import plesk plan` | Probelauf: Liste aller Änderungen, Konflikte, fehlender Platz | Sekunden |
| 3 | `hserv import plesk apply` | legt alles an; Passwörter kommen über SSH direkt in den Agenten, werden gehasht, nie gespeichert | Minuten |
| 4 | `hserv import plesk sync` | rsync der Maildirs (beliebig oft wiederholbar) | Stunden, je nach Leitung |
| 5 | DNS umstellen, dann `hserv import plesk sync --final` | letzter Abgleich, danach nimmt nur noch hAI.SERV Mail an | Minuten |
| 6 | `hserv ssl issue …`, `hserv import plesk verify` | neue Zertifikate, Vergleich Nachrichtenzahl je Ordner alt/neu | Minuten |

## 3. Technische Entscheidungen

1. **rsync statt imapsync:** Beide Seiten nutzen Dovecot mit Maildir. rsync ist schneller, überträgt Flags und Ordner 1:1 und behält `dovecot-uidlist`, damit Handys und Thunderbird nicht alles neu laden. Index-Dateien (`dovecot.index*`) werden nicht kopiert, Dovecot baut sie neu. imapsync bleibt als Notlösung für einzelne Postfächer.
2. **Ziehen statt schieben:** Der neue Server holt per SSH mit eigenem Schlüssel. Auf sshmail wird nichts installiert und nichts verändert. Der Schlüssel wird nach dem Umzug entfernt.
3. **Passwörter:** Werden nur im Speicher des Agenten verarbeitet, sofort bcrypt, nie in Dateien, Logs oder der Inventur.
4. **Zertifikate:** Neu über Let's Encrypt, sobald die DNS-Einträge auf den neuen Server zeigen. Bis dahin nutzt Mail das Panel-Zertifikat.
5. **Rückweg:** Bis Schritt 5 bleibt Plesk unverändert und voll funktionsfähig. Nach dem Umschalten bleibt Plesk 14 Tage erreichbar. Zurück geht es nur durch das Zurückstellen der DNS-Einträge.

## 4. Was hAI.SERV dafür vorher können muss

| Funktion | Warum | Aufwand |
|---|---|---|
| Maildomain ohne Website (`hserv mail enable --mail-only`) | demomarketing.de, nervbolle.de | klein |
| Weiterleitung mit Kopie im Postfach | 5 Postfächer | klein (Postfix-Alias auf sich selbst + Ziel) |
| Mehrere Alias-Adressen pro Postfach | paulacat, info-Aliase | vorhanden (Weiterleitung auf Postfach) |
| Passwort-Hash importieren statt Klartext setzen | Sicherheit | klein (interne Agent-Aktion) |
| Modul `internal/importer/plesk` mit SSH-Client | Kern des Sprints | mittel |
| CI-Test mit nachgebauter Plesk-Struktur (Container mit `mail_auth_view`-Attrappe und Maildirs) | ohne echten Plesk prüfbar | mittel |

## 5. Umstellung DNS (Daniel)

1. 48 h vorher: TTL für MX und A/AAAA von lienhard.tv, mail.lienhard.tv, demomarketing.de, nervbolle.de auf 300 s senken.
2. Schritt 4 (Vorab-Kopie) laufen lassen.
3. Umschalten: MX und A auf den neuen Server, SPF/DKIM/DMARC aus `hserv mail dns DOMAIN` eintragen.
4. Sofort `hserv import plesk sync --final`.
5. Prüfen: Testmail rein und raus, mail-tester, Login mit altem Passwort in Thunderbird/Handy.

## 6. Offen

- **Zielserver:** Auf welchem Server läuft hAI.SERV produktiv? Er braucht mindestens 60 GB freien Platz (42 GB Mail plus Puffer) und eine feste IP mit Reverse-DNS.
- **Website lienhard.tv (137 MB):** mitnehmen (rsync nach `/var/www/lienhard.tv/htdocs`) oder neu aufsetzen?
- **mail.lienhard.tv:** In Plesk eine eigene Domain mit Hosting. In hAI.SERV wird sie zum Hostnamen des Servers (Webmail und Mail-Zertifikat).
