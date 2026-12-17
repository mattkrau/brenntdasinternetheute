# Brennt das Internet heute wieder?

**[brenntdasinternetheute.de](https://brenntdasinternetheute.de)**: eine Seite, eine Frage, eine Antwort.

Mehrmals am Tag sammelt ein Skript die Security-Meldungen der letzten ~30 Stunden ein, lässt
Claude bewerten, ob ein echter Knaller dabei ist (Kaliber Log4Shell, Citrix Bleed, NemesIIS), und
baut daraus eine statische Seite mit **JA**, **BRENNT NOCH** oder **NEIN**. Alle Läufe landen im
Archiv, durch das man tageweise zurückblättern kann.

## Die drei Zustände

| Zustand | Bedeutung |
|---|---|
| **JA** | Neuer Großbrand: kritische Lücke (typ. CVSS ≥ 9) in weit verbreiteter, aus dem Internet erreichbarer Software **und** aktive Ausnutzung, Massenscans oder ein öffentlicher, leicht nutzbarer Exploit |
| **BRENNT NOCH** | Ein Brand der letzten Tage eskaliert weiter: anhaltende Massenausnutzung, neue Angriffswellen, weitere ausgenutzte Lücken im selben Produkt oder neue große Opfer |
| **NEIN** | Nichts davon. Auffälliges knapp unter der Schwelle erscheint als „Es glimmt“ |

Pro Lauf zeigt die Seite bis zu **zwei getrennte Themen**, jedes mit eigener Schlagzeile,
Begründung und 1–3 Links.

## Wie es funktioniert

1. **Sammeln:** RSS/Atom von heise Security, heise Security-Alerts, BleepingComputer und
   The Hacker News sowie neue Einträge im [CISA-KEV-Katalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
2. **Bewerten:** ein einzelner Call an die Claude API (Sonnet 5.5, Denktiefe `medium`). Die Meldungen
   gehen als nummerierte Liste rein, zurück kommt JSON mit Themen, Stufe (`brand`, `noch`, `glimmt`),
   Schlagzeile, Begründung und Link-**IDs**. Als Kontext bekommt Claude die Brände der letzten 7 Tage
   aus dem Verlauf mit, damit es „brennt noch“ von „neuer Brand“ unterscheiden kann.
3. **Bauen:** Startseite, Archiv und `status.json` werden bei jedem Lauf komplett neu erzeugt und
   über GitHub Pages veröffentlicht. Der Verlauf wird ins Repo zurückcommittet.

### Sicherheit und Robustheit

- **Feed-Inhalte gelten als unvertrauenswürdig.** Claude bekommt keine Tools, nur Text rein und JSON
  raus. Links werden ausschließlich über IDs aus der gelieferten Liste übernommen, untergeschobene
  oder erfundene URLs sind damit ausgeschlossen. Eine präparierte Meldung kann im schlimmsten Fall
  ein falsches Urteil erzeugen, aber nichts ausführen.
- **Lieber laut scheitern:** Schlägt die Bewertung fehl, wird der Lauf rot, GitHub schickt eine Mail
  und die alte Seite bleibt stehen. Bei Überlastung (429/529) oder Netzfehlern gibt es bis zu
  4 Versuche.
- **Fallback:** Nur wenn gar kein API-Key gesetzt ist, entscheidet eine grobe Keyword-Heuristik.
- Die Seite selbst lädt nichts von Dritten: keine Fonts, kein Tracking, kein JavaScript.

## Dateien

| Datei | Inhalt |
|---|---|
| `update.py` | Das komplette Skript, nur Python-Standardbibliothek (≥ 3.10) |
| `template.html` | Startseite (drei Designs je nach Zustand) |
| `template_archiv.html` | Archiv-Übersicht und Tagesseiten |
| `static/` | Wird 1:1 mit veröffentlicht, z. B. `impressum.html` |
| `data/history.json` | Verlauf, ein Eintrag pro Lauf (max. 5000, ca. 4 Jahre) |
| `.github/workflows/brand-check.yml` | Zeitplan, Bewertung, Commit des Verlaufs, Deployment |

Erzeugt wird `public/` mit:

- `index.html`: die aktuelle Lage
- `archiv/index.html`: alle Tage nach Monaten
- `archiv/JJJJ-MM-TT.html`: alle Läufe eines Tages, mit Vor/Zurück-Navigation
- `status.json`: maschinenlesbar, siehe unten
- `CNAME` und der Inhalt von `static/`

## Einrichtung (GitHub Actions + Pages)

1. Repo anlegen und alle Dateien pushen. Bei Upload über die Weboberfläche darauf achten, dass der
   versteckte Ordner `.github` mitkommt.
2. API-Key aus der [Claude Console](https://platform.claude.com/settings/keys) unter
   *Settings → Secrets and variables → Actions* als `ANTHROPIC_API_KEY` hinterlegen. Am besten einen
   eigenen Key nur für dieses Projekt und in der Console ein Ausgabenlimit setzen.
3. *Settings → Pages → Source:* **GitHub Actions**.
4. DNS für die Apex-Domain:

   ```
   A     @    185.199.108.153
   A     @    185.199.109.153
   A     @    185.199.110.153
   A     @    185.199.111.153
   AAAA  @    2606:50c0:8000::153
   AAAA  @    2606:50c0:8001::153
   AAAA  @    2606:50c0:8002::153
   AAAA  @    2606:50c0:8003::153
   CNAME www  <github-user>.github.io.
   ```

   Hinter Cloudflare: Entweder die Records auf *DNS only* stellen, dann stellt GitHub das
   Zertifikat aus und *Enforce HTTPS* lässt sich aktivieren. Oder den Proxy anlassen und HTTPS in
   Cloudflare erledigen (SSL-Modus *Full*, *Always Use HTTPS*). Dann bleibt die Checkbox bei GitHub
   ausgegraut.
5. `SITE_DOMAIN` im Workflow auf die eigene Domain setzen.
6. *Actions → Brand-Check → Run workflow* einmal manuell starten, danach unter *Settings → Pages*
   die Custom Domain prüfen.

## Zeitplan

Der Workflow hat zwei Cron-Zeitpunkte (05:23 und 11:41 UTC, also 06:23 und 12:41 MEZ) und lässt sich
jederzeit manuell starten. Mehrere Läufe pro Tag sind gewollt: Jeder landet im Archiv, für den Tag
zählt der schärfste.

**Achtung:** GitHub startet `schedule`-Workflows nicht zuverlässig. Gerade bei neuen Repos fallen sie
gerne stundenlang oder ganz aus. Wer es pünktlich braucht, stößt den Workflow von außen an, z. B. per
systemd-Timer im Homelab. Dafür braucht es einen Fine-grained Token, der auf dieses eine Repo
beschränkt ist und nur **Actions: Read and write** darf.

`/usr/local/bin/brand-check-trigger.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
REPO="<github-user>/brenntdasinternetheute"
: "${GH_TOKEN:?GH_TOKEN fehlt}"
curl --fail-with-body -sS -X POST \
  -H "Accept: application/vnd.github+json" \
  -H "Authorization: Bearer ${GH_TOKEN}" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "https://api.github.com/repos/${REPO}/actions/workflows/brand-check.yml/dispatches" \
  -d '{"ref":"main"}'
```

`/etc/systemd/system/brand-check-trigger.service`:

```ini
[Unit]
Description=Brand-Check auf GitHub anstoßen
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
DynamicUser=yes
EnvironmentFile=/etc/brand-check-trigger.env
ExecStart=/usr/local/bin/brand-check-trigger.sh
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
```

`/etc/systemd/system/brand-check-trigger.timer`:

```ini
[Unit]
Description=Brand-Check anstoßen

[Timer]
OnCalendar=*-*-* 06:15:00 Europe/Berlin
OnCalendar=*-*-* 13:15:00 Europe/Berlin
Persistent=true
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
```

`/etc/brand-check-trigger.env` (chmod 600) enthält nur `GH_TOKEN=github_pat_...`.

```
sudo systemctl daemon-reload && sudo systemctl enable --now brand-check-trigger.timer
```

## Kosten

Ein Lauf kostet mit Sonnet 5.5 typischerweise 2–4 Cent, im ungünstigsten Fall etwa 8 Cent. Der
größte Posten ist das Nachdenken vor der Antwort, das bis zu 8000 Output-Tokens nutzen darf. Bei
2–4 Läufen am Tag sind das wenige Euro im Monat. GitHub Actions und Pages sind für öffentliche
Repos kostenlos.

## Konfiguration

Alles über Umgebungsvariablen im Workflow, Standardwerte in Klammern:

| Variable | Zweck |
|---|---|
| `ANTHROPIC_API_KEY` | API-Key (Secret). Ohne Key läuft die Keyword-Heuristik |
| `CLAUDE_MODEL` | Modell (`claude-sonnet-5-5`) |
| `BRANDCHECK_EFFORT` | Denktiefe `low` / `medium` / `high` (`medium`) |
| `SITE_DOMAIN` | Domain für CNAME, Meta-Tags und `status.json` (`brenntdasinternetheute.de`) |
| `WINDOW_HOURS` | Wie weit zurück Meldungen berücksichtigt werden (`30`) |
| `REPO_URL` | Link „Quellcode auf GitHub“ im Footer (in Actions automatisch das eigene Repo) |

Weitere Stellschrauben in `update.py`: `FEEDS` (Quellen) und `SYSTEM_PROMPT` (Bewertungskriterien).
Das Design steckt komplett in den beiden Templates.

## status.json

Unter `https://brenntdasinternetheute.de/status.json`, z. B. für Dashboards oder Home Assistant:

```json
{
  "brennt": false,
  "zustand": "noch",
  "titel": "Microsoft IIS/ASP.NET: NemesIIS-Angriffe eskalieren bis zur Ransomware",
  "themen": [
    {
      "stufe": "noch",
      "titel": "Microsoft IIS/ASP.NET: NemesIIS-Angriffe eskalieren bis zur Ransomware",
      "begruendung": "…",
      "links": [{ "titel": "…", "url": "https://…", "quelle": "BleepingComputer" }]
    }
  ],
  "aktualisiert": "2026-12-17T19:21:12+00:00",
  "archiv": "https://brenntdasinternetheute.de/archiv/2026-12-17.html"
}
```

`brennt` ist nur bei **JA** `true`. Für alle drei Zustände ist `zustand` (`ja` / `noch` / `nein`)
das richtige Feld.

## Lokal testen

```
python3 update.py
```

```
ANTHROPIC_API_KEY=sk-ant-... python3 update.py
```

Ohne Key entscheidet die Heuristik. Das Ergebnis liegt in `public/`. Achtung: Jeder lokale Lauf hängt
einen Eintrag an `data/history.json` an. Die Änderung also nicht mitcommitten, wenn es nur ein Test
war.

## Ohne GitHub betreiben

`update.py` läuft überall mit Python ≥ 3.10. `public/` von einem beliebigen Webserver ausliefern
lassen und das Skript per systemd-Timer starten, im Service mit `WorkingDirectory` auf das
Projektverzeichnis und `EnvironmentFile` für `ANTHROPIC_API_KEY` und `SITE_DOMAIN`. Den Verlauf in
`data/history.json` dann selbst sichern.

## Rechtliches

Für eine öffentliche Seite in Deutschland braucht es ein Impressum und eine Datenschutzerklärung.
`static/impressum.html` wird automatisch veröffentlicht und im Footer verlinkt. Die Bewertungen
entstehen automatisiert mit einem KI-Modell und sind ohne Gewähr. Maßgeblich sind die verlinkten
Originalmeldungen und die Hinweise der Hersteller.
