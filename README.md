# Webspace Guard

Überwacht Webspaces (Joomla, WordPress oder beliebige andere Seiten) auf ungewollte Dateiänderungen.
Der Container spiegelt den Webspace regelmäßig per **FTP, FTPS oder SFTP** in ein lokales Git-Repository,
meldet Abweichungen per **E-Mail oder Telegram** und bietet eine Weboberfläche, in der man Änderungen
ansieht, **bestätigt** oder auf dem Server **wiederherstellt**.

![Webspace Guard: unbestätigte Änderungen mit Bewertung](docs/screenshot.png)

Weil die Prüfung außerhalb des Webservers läuft, kann ein Angreifer auf dem Webspace weder den Prüfer
noch die Vergleichsdaten manipulieren. Nebenbei entsteht eine vollständige Dateisicherung mit Historie.

## Start mit fertigem Image (empfohlen)

[`docker-compose.server.yml`](docker-compose.server.yml) als `docker-compose.yml` in einen leeren Ordner legen,
`ADMIN_PASSWORD` ändern und starten:

```bash
docker compose up -d
# Oberfläche: http://localhost:8080
```

Auf neue Version aktualisieren (Daten in `./data` bleiben erhalten):

```bash
docker compose pull && docker compose up -d
```

Image-Tags: `latest` = letztes Release, `1.2.3` / `1.2` = feste Version, `main` = aktueller Entwicklungsstand.
Die laufende Version steht oben rechts in der Oberfläche.

## Selbst bauen

```bash
# docker-compose.yml: ADMIN_PASSWORD ändern
docker compose up -d --build
```

Alle Daten liegen in `./data` (Datenbank, Schlüssel, Sicherungen). Dieses Verzeichnis gehört ins Backup.
Zugangsdaten (FTP, SMTP, Telegram) werden verschlüsselt gespeichert; der Schlüssel liegt in `data/secret.key`.

## Ablauf

1. **Webspace anlegen**: Zugang, Wurzelordner, Prüfintervall und Ausschlüsse eintragen, „Verbindung testen“.
2. **Jetzt prüfen**: Der erste Lauf lädt alles herunter und legt die *Erstsicherung* als Basis an.
   Gleichzeitig werden alle Dateien auf typische Schadcode-Muster durchsucht. Treffer werden angezeigt
   und gemeldet, denn sie gehören sonst ungeprüft zur Basis.
3. Danach prüft der Container im eingestellten Intervall:
   - **Schnellprüfung**: vergleicht Größe und Änderungszeit, lädt nur Geändertes.
   - **Vollprüfung** (Standard alle 24 h): lädt alles neu und vergleicht den Inhalt. Damit fallen auch
     Änderungen auf, bei denen die Dateizeit zurückgesetzt wurde.
4. Bei Abweichungen kommt eine Meldung. In der Oberfläche sieht man pro Datei Art (neu, geändert, gelöscht),
   Bewertung (hoch, mittel, niedrig) und den Diff.
   - **Bestätigen**: Änderung war in Ordnung (z. B. Joomla- oder Erweiterungs-Update). Sie wird zur neuen Basis.
   - **Wiederherstellen**: geänderte oder gelöschte Dateien werden aus der Sicherung hochgeladen,
     **neue Dateien werden auf dem Server gelöscht**.
   - **Bestätigten Stand als ZIP herunterladen**: für eine komplette Neuinstallation von Hand.

## Protokolle

| Protokoll | Geschwindigkeit | Voraussetzung |
|---|---|---|
| **SSH + rsync** (empfohlen) | sehr schnell: nur Unterschiede, komprimiert; Vollprüfung vergleicht Prüfsummen direkt auf dem Server | SSH-Zugang, `rsync` auf dem Server |
| SFTP | mittel, mehrere parallele Verbindungen | SFTP-Zugang |
| FTPS / FTP | langsam bei vielen Dateien, parallele Verbindungen | FTP-Server mit `MLSD` |

Bei **SSH + rsync** ist der Wurzelordner der Pfad nach der SSH-Anmeldung, relativ zum Home-Verzeichnis
(z. B. `htdocs`) oder absolut. Ermitteln mit `ssh benutzer@server`, dann `pwd` und `ls`.
Ob rsync vorhanden ist: `ssh benutzer@server rsync --version`.
Wiederherstellungen laufen per SFTP über denselben Zugang.

Ein Wechsel des Protokolls ist jederzeit möglich; die vorhandene Sicherung wird weiterverwendet.

## Ausschlüsse

Eine Regel pro Zeile, relativ zum Wurzelordner:

| Regel | Wirkung |
|---|---|
| `cache/` | Ordner `cache` im Wurzelordner samt Inhalt |
| `*/cache/` | jeder Ordner `cache`, egal in welcher Tiefe |
| `*.log` | Dateien mit dieser Endung überall |
| `images/backup/*.zip` | Muster auf den ganzen Pfad |
| `# …` | Kommentar |

Vorgabe für Joomla: `cache/`, `tmp/`, `administrator/cache/`, `administrator/logs/`, `logs/`, `.git/`.
Bilder (`images/`) werden bewusst mitgesichert.

Liegen Backups (z. B. Akeeba- oder EJB-Archive) im Webspace, sollte deren Ordner ausgeschlossen werden,
sonst wird jedes neue Backup heruntergeladen und gemeldet.

## Bewertung

Die Bewertung ersetzt keinen Virenscanner, priorisiert aber:

- **hoch**: Skripte in Bild- und Upload-Ordnern, PHP-Code in Bildern, `.htaccess`/`.user.ini`,
  typische Webshell-Muster (`eval(base64_decode(…))`, `eval($_POST…)` usw.)
- **mittel**: sonstige neue/geänderte PHP-Dateien, `configuration.php`, Shell- oder Upload-Funktionen
- **niedrig**: Bilder, CSS, JS ohne Auffälligkeiten

Unter *Einstellungen* lässt sich wählen, ob jede Änderung oder nur „hoch“ gemeldet wird.
Gleiche offene Änderungen werden nur einmal gemeldet.

## Telegram

1. Bei @BotFather `/newbot` → Token kopieren.
2. Dem neuen Bot eine Nachricht schreiben.
3. `https://api.telegram.org/bot<TOKEN>/getUpdates` öffnen, `chat.id` ablesen.
4. Beides unter *Einstellungen* eintragen und „Testnachricht senden“.

## Hinweise

- SSH merkt sich den Serverschlüssel beim ersten Kontakt (`data/known_hosts_ssh`).
- FTP-Server müssen `MLSD` unterstützen (ProFTPD, Pure-FTPd und vsftpd tun das). Wenn nicht: SFTP nutzen.
- SFTP merkt sich den Serverschlüssel beim ersten Kontakt (`data/known_hosts`). Ändert er sich später,
  schlägt die Verbindung bewusst fehl.
- Unverschlüsseltes FTP überträgt das Passwort im Klartext. Wenn der Hoster es anbietet, FTPS oder SFTP verwenden.
- Ändert ein Angreifer die Datenbank (z. B. neue Admin-Benutzer, Schadcode in Beiträgen), sieht ein
  Dateiwächter das nicht.

## Lizenz

GPL-3.0-or-later
