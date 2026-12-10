# brenntdasinternetheutewieder.de

Einmal am Tag: Security-News der letzten ~30 h einsammeln, Claude entscheiden lassen,
ob ein echter Knaller dabei ist, und die Seite mit **JA** oder **NEIN** neu bauen.

## Wie es funktioniert

- **Quellen:** heise Security, heise Security-Alerts, BleepingComputer, The Hacker News (RSS/Atom)
  und neue Einträge im CISA-KEV-Katalog.
- **Bewertung:** ein einzelner Call an die Claude API. Die Meldungen gehen als nummerierte Liste rein,
  zurück kommt JSON mit Urteil, Schlagzeile, Begründung und bis zu 3 Link-**IDs**.
  Links werden nur aus der gelieferten Liste übernommen, erfundene URLs sind damit ausgeschlossen.
- **Fallback:** ohne API-Key oder bei API-Fehler entscheidet eine Keyword-Heuristik
  (aktiv ausgenutzt + kritisch + KEV/mehrere Quellen).
- **Ausgabe:** `public/index.html`, `public/status.json` (maschinenlesbar), `public/CNAME`.
  Der Verlauf liegt in `data/history.json` und wird vom Workflow zurückcommittet.
- Keine externen Requests auf der Seite (keine Fonts, kein Tracking, kein JS).

## Einrichtung (GitHub Actions + Pages)

1. Neues Repo anlegen und alle Dateien pushen.
2. API-Key unter *Settings → Secrets and variables → Actions* als `ANTHROPIC_API_KEY` anlegen.
3. *Settings → Pages → Source:* **GitHub Actions** auswählen.
4. DNS bei deinem Registrar für die Apex-Domain:

   ```
   A     @    185.199.108.153
   A     @    185.199.109.153
   A     @    185.199.110.153
   A     @    185.199.111.153
   AAAA  @    2606:50c0:8000::153
   AAAA  @    2606:50c0:8001::153
   AAAA  @    2606:50c0:8002::153
   AAAA  @    2606:50c0:8003::153
   CNAME www  <dein-github-user>.github.io.
   ```

5. *Actions → Brand-Check → Run workflow* einmal manuell starten.
6. Unter *Settings → Pages* die Custom Domain prüfen und **Enforce HTTPS** aktivieren.

Danach läuft es täglich um 06:07 (MEZ) bzw. 07:07 (MESZ). Weil der Workflow jeden Tag
`history.json` committet, deaktiviert GitHub den Zeitplan auch nicht wegen Inaktivität.

## Lokal testen

```
python3 update.py
```

```
ANTHROPIC_API_KEY=sk-ant-... python3 update.py
```

Die Seite liegt dann in `public/index.html`.

## Anpassen

| Was | Wo |
|---|---|
| Quellen | `FEEDS` in `update.py` |
| Strenge der Bewertung | `SYSTEM_PROMPT` in `update.py` |
| Modell | `CLAUDE_MODEL` im Workflow |
| Zeitfenster | Umgebungsvariable `WINDOW_HOURS` (Standard 30) |
| Design | `template.html` |
| Impressum | `static/impressum.html` anlegen – wird automatisch kopiert und im Footer verlinkt |

## Alternative: im Homelab statt auf GitHub

`update.py` braucht nur Python 3.10+. Den Ordner `public/` von nginx/Caddy ausliefern
lassen und täglich per systemd-Timer starten.

`/etc/systemd/system/brand-check.service`:

```ini
[Unit]
Description=Brennt das Internet heute wieder?
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=brandcheck
WorkingDirectory=/opt/brenntdasinternet
EnvironmentFile=/etc/brand-check.env
ExecStart=/usr/bin/python3 /opt/brenntdasinternet/update.py
```

`/etc/systemd/system/brand-check.timer`:

```ini
[Unit]
Description=Täglicher Brand-Check

[Timer]
OnCalendar=*-*-* 06:07:00
Persistent=true
RandomizedDelaySec=120

[Install]
WantedBy=timers.target
```

`/etc/brand-check.env` (chmod 600):

```
ANTHROPIC_API_KEY=sk-ant-...
CLAUDE_MODEL=claude-sonnet-5-5
```

```
sudo systemctl daemon-reload && sudo systemctl enable --now brand-check.timer
```
