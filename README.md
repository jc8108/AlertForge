# AlertForge

**A desktop workbench for SOC analysts.** Paste an alert, get its key fields pulled out, investigate the account or host in Rapid7, and turn it all into a finished ticket write-up — in one app.

![AlertForge Workspace](docs/images/workspace.png)

## What it does

- **Parses alert logs** from Rapid7 InsightIDR and Microsoft Sentinel / Defender into a clean field table.
- **Fills ticket templates** (escalation and false-positive) from the parsed fields, so write-ups take seconds.
- **Investigates in Rapid7** — searches a client's logs for a user, host, IP or hash and summarizes what happened.
- **Builds a client-ready report** of everything an account did during a period.
- **Builds hunting queries** — send it a user, host, IP or hash and get ready-to-copy KQL and LEQL queries.
- **Keeps your notes, templates and incidents** in one local database.
- **Right-click anything** — an IP, user, hash, process name — to send it to another tab, look it up on VirusTotal, or search the web or ServiceNow.

## Tabs at a glance

| Tab | Use it to |
|---|---|
| **Workspace** | Paste and parse logs, write your analysis, build the ticket output |
| **Templates** | Manage ticket templates, query templates and AI prompts |
| **Query** | Get ready-to-copy KQL / LEQL queries for any user, host, IP or hash |
| **Investigate** | Search a client's Rapid7 logs for an entity; open the full or client report |
| **Ask AI** | Ask Anthropic, OpenAI or a local model about the incident — sanitized, and previewed before sending |
| **Incidents** | Save, search, reload and set the status of incidents |
| **Notes** | Keep KB articles, procedures and saved queries (rich text) |
| **Sanitize** | Redact IPs, emails, hosts, users and more before sharing a log |
| **Text Tools** | Decode, extract, defang, sort and de-duplicate text |
| **Mappings** | Teach AlertForge a new log format — no code needed |

Tabs you don't use can be hidden from **View → Show/Hide Tabs**.

## Getting started

**Requirements:** Windows, Python 3.10+

```
git clone https://github.com/jc8108/AlertForge.git
cd AlertForge
pip install -r requirements.txt
python app.py
```

**Standalone .exe:** run `build.bat` (Windows only). The exe appears in `dist\`. Keep `field_mappings.json` next to it.

## Optional setup

Everything works out of the box except the integrations below, which are set up in **Settings**:

| Feature | Setting | What you need |
|---|---|---|
| Investigate (Rapid7) | **Settings → IR Agent** | A Rapid7 Organization API key per client |
| Ask AI | **Settings → AI** | An Anthropic or OpenAI API key, or a local Ollama server |
| Search in ServiceNow | **Settings → ServiceNow** | Your instance address (uses your browser sign-in) |
| Web search engine | **Settings → Web Search** | Nothing — Google by default; pick another or add your own |

API keys are stored in **Windows Credential Manager**, never in a file.

## Screenshots

<details>
<summary><b>Investigate tab</b> — search a client's Rapid7 logs for an entity</summary>

![Investigate tab](docs/images/investigate.png)
</details>

<details>
<summary><b>Client report</b> — what an account did across all sources</summary>

![Account Activity Summary](docs/images/client-report.png)
</details>

## Supported logs

- **Rapid7 InsightIDR:** ingress authentication (O365 / Entra ID sign-ins), Active Directory and O365 admin / inbox-rule events, endpoint process activity, virus alerts, web activity, Sysmon
- **Microsoft Sentinel / Defender:** SigninLogs, AuditLogs, OfficeActivity, device process and network events, failed logons, USB file copies, malicious-link alerts
- **Windows Security events via NXLog / Bindplane:** logons, process creation, account and group changes — even when the event arrives as escaped JSON inside `"message"`
- **PowerShell logging:** script blocks (4104) with the full script viewable, and module logging (4103) with `-EncodedCommand` decoded
- **Linux:** auditd records (failed/successful auth, logins, commands) and syslog lines, with sshd login details pulled out — raw or wrapped by a forwarder (Chronicle, Bindplane)
- **Anything else:** falls back to generic field matching — or add a profile in the **Mappings** tab

## Your data stays local

- Incidents, notes and templates live in `alertforge.db` next to the app.
- Nothing is sent anywhere unless you use an integration: Rapid7 (Investigate), your chosen AI provider (Ask AI — sanitized text only, shown to you first), or a link you click (VirusTotal, ServiceNow, web search).

## Extending AlertForge

Tabs and right-click actions can come from plugins. Drop a plugin into an `integrations/` folder next to the app — see **[PLUGINS.md](PLUGINS.md)**.

## Documentation

| Document | For |
|---|---|
| [User Guide](User%20Guide.txt) | Day-to-day use, tab by tab |
| [Technical details](docs/DETAILS.md) | How each feature works, log profiles, field mapping syntax, reports |
| [PLUGINS.md](PLUGINS.md) | Writing plugins and integrations |
| [CHANGELOG](CHANGELOG.md) | What changed in each version |

## Project layout

```
app.py               the desktop app (Tkinter)
parser_core.py       log parsing, templates, sanitizer, database (no UI)
field_mappings.json  log profiles: which fields to pull from which log types
alertforge/          plugin framework + built-in plugins (IR Agent, ServiceNow, quick actions)
integrations/        drop-in plugins (optional)
test_parser.py       parser and database tests
test_plugins.py      plugin, Investigate and report tests
```

## Running the tests

```
python test_parser.py
python test_plugins.py
```

## License

[MIT](LICENSE) — free to use, modify and share.
