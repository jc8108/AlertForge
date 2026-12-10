# AlertForge — technical details

The in-depth companion to the [README](../README.md): how each feature works, the log profiles, the field-mapping syntax and the reports. For everyday use, see the [User Guide](../User%20Guide.txt).

**Contents**

1. [Workspace and the log parser](#1-workspace-and-the-log-parser)
2. [Built-in log profiles](#2-built-in-log-profiles)
3. [Adding your own log types (Mappings tab)](#3-adding-your-own-log-types-mappings-tab)
4. [Templates and placeholders](#4-templates-and-placeholders)
5. [Query tab](#5-query-tab)
6. [Investigate tab (Rapid7 / IR Agent)](#6-investigate-tab-rapid7--ir-agent)
7. [Ask AI](#7-ask-ai)
8. [Incidents, Notes, Sanitize, Text Tools](#8-incidents-notes-sanitize-text-tools)
9. [Right-click actions, ServiceNow and plugins](#9-right-click-actions-servicenow-and-plugins)
10. [Settings, secrets and app behavior](#10-settings-secrets-and-app-behavior)
11. [Files and where data lives](#11-files-and-where-data-lives)
12. [Building and testing](#12-building-and-testing)

---

## 1. Workspace and the log parser

### What you can paste

- A single JSON object, a JSON array of objects, or newline-delimited JSON (one object per line).
- **Logs wrapped by a forwarder.** NXLog, Bindplane, Fluent Bit and Rapid7 raw logs put the real event in a field like `"message"` as escaped JSON text (`"message": "{\"EventID\":4728,…}"`). That inner event is unwrapped and its fields replace the wrapper field, so profiles match on them. Pasting just the escaped text (`{\"EventID\"…`), or a cut-off copy, is unescaped automatically.
- **Syslog and key=value text.** A syslog line or Linux audit record, pasted on its own or sitting in a forwarder's `"message"`, is split into fields (`syslog_host`, `syslog_app`, and each `key=value` pair).
- **Alert text with an Entities table**, as copied from a Sentinel / Defender incident page (`value<TAB>type` rows such as `2602:fad4:28::8bdc  Ip`, `Jane Doe  Account`; columns separated by a tab or 2+ spaces). Recognized types:
  - Ip, Account, Host, Url, File, FileHash, Mailbox, Dns, Process;
  - anything else listed goes under *other*.

  Every IP goes into **Source IP**, accounts into **User**, hosts into **Host** (several values are joined as `a; b; c`, like aggregated Sentinel alerts). URLs, domains, mailboxes, files, hashes and processes get their own `entity_*` fields, and `alert_name` / `description` come from the text around the table. The parse status says what was read, e.g. *9 IP addresses, 1 account*.
- **Partial pastes are fine.** A fragment missing its outer `{ }` is repaired automatically, and a profile is detected from a *majority* of its identifying keys, so the top half of a log is usually enough. Fields that weren't in the paste show blank, and a warning tells you a repair or partial match happened.
- **Raw Windows paths are fixed automatically.** A path pasted straight into a JSON string (`"C:\WINDOWS\system32\svchost.exe"`) has illegal backslash escapes; the parser escapes them before parsing so the full nested structure is kept. Valid JSON (including already-escaped `\\`) is never touched, and a warning is shown when the repair runs.

### How fields are extracted

1. The parser checks the log against each profile in `field_mappings.json` using that profile's identifying keys.
2. On a match, fields are pulled with that profile's mapping, and the **Extracted Fields** table shows that profile's field set (an auth log shows GeoIP/device fields, a process log shows hashes and signing status, and so on).
3. With no match, it falls back to generic key-name matching and warns you to double-check the values.

Every profile also fills a common baseline where it can — `user`, `domain`, `host`, `src_ip`, `dst_ip`, `process`, `cmdline`, `parent_process`, `parent_cmdline`, `timestamp`, `event_id`, `event_type`, `result`, `location`, `device_os` — so generic templates using `{host}` or `{process}` work whatever log type you parsed.

**Extracted Fields table**
- Fields that came back with a value are listed first, empty fields below; each group keeps the profile's field order.
- Click a value to copy it (always the whole value).
- A long or multi-line value — a PowerShell script block, a long command line, a payload — shows as one shortened line ending in `(N lines)`. Right-click the row → **View full value** to open it in a window with its line breaks and indentation kept, **Copy All**, **Wrap long lines** and **Send to Text Tools**; select part of it and right-click for the usual Text Tools / search menu.
- A **VT** link appears on any value that is exactly one IP or hash, or contains exactly one URL. Multi-value fields (`"a; b"`) deliberately get no link. Links are built locally; nothing is looked up until you click.
- Right-click a row for "Send to" actions (see [section 9](#9-right-click-actions-servicenow-and-plugins)). A row holding several values (`a; b; c`) offers **Send all N to Query**, **Send to Text Tools** and **Copy one per line** instead.

**Manual profile override.** The **Profile** dropdown next to Parse Logs defaults to *Auto-detect*. If two profiles share enough generic field names that the wrong one wins, pick the right one and parse again. It resets to Auto-detect on New Incident.

**More than one log.** **+ Log** next to the Paste Logs title adds a log tab (up to 5); the **Log 1 / Log 2** chips switch between them and **✕** removes the one shown. Each log keeps its own text, profile choice, parse result and Extracted Fields. Pasting several logs into one box (back to back, one per line, or a JSON array) and clicking **Parse Logs** offers to split them into tabs — without splitting, only the first would be parsed. Ticket templates, Field Summary and plugins (`get_parsed_fields`, `log_parsed`, which fires again on switching) use the **log being viewed**. Ask AI, **Query → From Workspace** and saved incidents use **every** log: the incident stores each tab (and reopens with all of them), and its searchable raw log text labels them `===== Log 1 (SigninLogs) =====`.

### Placeholders and highlighting

| Syntax | Behavior when the field is missing |
|---|---|
| `{field}` | Shows `[field]`, so you notice and fill it in |
| `#field` | Left as literal text, so `#1234`-style ticket numbers are never corrupted |

- `#analysis` / `{analysis}` inserts whatever is in the Analysis box.
- **Resolve #Tags** fills tags you typed directly into the output; **Remove Unresolved** deletes leftover placeholders.
- **Copy Output** checks first (`check_output_before_copy` in `parser_core.py`) and, if anything turns up, lists it with **Copy anyway?**. It looks for:
  - unfilled `#tag` / `{field}` / `[field]` placeholders (same rules as the yellow highlighting, so `#1234` and ticket numbers are ignored);
  - `REDACTED`, `XXX…` and `<placeholder>` stand-ins (links in `<…>` are ignored);
  - copy/paste artifacts: a paragraph that appears more than once (a whole template pasted twice is one warning), or a repeated sentence of 30+ characters.

  Answering **No** leaves the clipboard alone and highlights the spots: repeats in lavender, unfilled values in yellow. The highlights clear as soon as the output is edited.
- Unresolved placeholders in Analysis and Ticket Output are highlighted yellow as you type. Only recognized field names are flagged, so `#1234` or `[redacted]` are never mistaken for a broken tag.

### Spell-check

Live spell-check runs on the **Analysis** box only (logs and JSON are full of legitimate non-words). Right-click a flagged word for suggestions or **Add to Dictionary**. Common SOC/IT terms are pre-allowed. It's optional: without the `pyspellchecker` package the app works the same, minus the underlines.

---

## 2. Built-in log profiles

| Profile id | Shown as | Source |
|---|---|---|
| `rapid7_o365_signin` | Ingress Authentication | Rapid7 O365 sign-ins; also parses Rapid7's Azure AD / Entra ID sign-ins (same envelope, `source_json.properties.*` shape) with extra Azure fields |
| `Active Directory` | Entra | Rapid7 Windows AD auth/asset events (e.g. 4648) **and** O365 admin / inbox-rule events. No single log has all six detect keys, so it always matches via the majority pass — by design |
| `rapid7_endpoint_process` | Endpoint Activity | Rapid7 Insight Agent process telemetry: process + parent, hashes, signing, reputation |
| `virus_alert` | Virus Alert | Rapid7 virus alerts (`risk`, `action`, `file_path`) |
| `web_activity` | Web Activity | Web proxy / URL activity |
| `registry_event` | Sysmon | Sysmon events (registry and others) |
| `successful_logon_and_faulre` | Successful Logon and Failure | Alerts pairing a failed and a successful logon |
| `malicious_link` | Malicious Link | Defender / O365 malicious-link alerts |
| `sentinel_signin` | SigninLogs | Sentinel `SigninLogs`: MFA detail, device compliance, browser, full location |
| `microsoft_sentinel_auditlogs` | AuditLogs | Sentinel `AuditLogs` (directory changes) |
| `sentinel_excessive_failed_logins` | Asset Authentications | "Excessive Failed Logins" (4625); hosts and IPs joined with `join_list` |
| `sentinel_office_activity` | OfficeActivity | Exchange admin operations, mostly inbox rules; `Parameters` flattened from its JSON-string form |
| `sentinel_device_network` | Device Network Events | Local/remote IP and port, protocol, initiating process, TLS/JA3/JA4 |
| `sentinel_device_process` | Device Process Events | Process + parent, hashes, signature, account SID/UPN, logon ID |
| `files_copied_to_usb` | Files Copied to USB | USB file copies; file names and folders aggregated across every pasted record (`all:` prefix) |
| `nxlog_windows_security` | Windows Security Event (NXLog / Bindplane) | Windows Security events from NXLog (`im_msvistalog`), usually forwarded by Bindplane wrapped in `"message"`. Covers logons (4624/4625: user, source IP, logon type, workstation, status), process creation (4688), account changes (4720…) and group membership (4728/4732/4756: `#group`, the member's name from its DN). `user` is the person, never a computer account: the subject who acted, or for logons the account logging on. Also fills the Rapid7 AD names (`#source_user`, `#target_account`, `#group`, `#action`), so the same templates work for both |
| `powershell_script_block` | PowerShell Script Block (4104) | PowerShell script block logging (`Microsoft-Windows-PowerShell/Operational` 4104), e.g. via NXLog/Chronicle. The whole script is the **Command Line** field (right-click → View full value to read it); also the user, host, script path, part N of M, every URL/IP written in the script (`urls_and_ips`) and a decoded `-EncodedCommand` if there is one. Comes before the Windows Security profile, which would otherwise match these too |
| `powershell_module_logging` | PowerShell Command (4103) | PowerShell module logging (4103): `ContextInfo` is split into Host Application (process + command line), Command Name, User, Script Name...; the `Payload` (parameter bindings) has its own field; `-enc` in the host application is decoded into `decoded_command` |
| `linux_auditd` | Linux Audit Event (auditd) | Linux audit records (`type=USER_AUTH msg=audit(...)`), raw or as a syslog line inside a forwarder's `"message"` (Chronicle `LINUX_OS`). The nested `msg='op=... acct="..." res=failed'` is opened up: user (`acct`), source IP (`addr`), process (`exe`), result, operation, uid/auid with their names; hex-encoded values (`acct=726F6F74`) are decoded and auditd's "unset" values (`?`, `4294967295`) are left blank |
| `linux_syslog` | Linux Syslog | Any other syslog line (RFC 5424 or `Dec  8 08:24:27 host app[pid]:`): host, app, pid, message. sshd login lines (`Failed password for invalid user admin from 203.0.113.7 port 52144`) also fill user, source IP, port, method and result |

---

## 3. Adding your own log types (Mappings tab)

Support a new alert type without touching code:

1. **Create a New Profile** — give it a name and the JSON key(s) that identify the log.
2. **Add / Update Field** — for each field, a name (becomes `{name}` / `#name` in templates), the JSON path, and an optional transform.
3. **Move Field Up / Down** — sets the row order in Extracted Fields.
4. **Test a Sample Log** — paste a log and preview what matches, without leaving the tab.

An **Advanced: Raw JSON** toggle exposes the whole `field_mappings.json`.

### Path syntax

| Syntax | Meaning |
|---|---|
| `a.b.c` | Nested keys |
| `a.b[0].c` | List index |
| `a.b[Name=Foo].Value` | Find a `{"Name": "Foo", "Value": …}` entry (O365/Rapid7 `ExtendedProperties`, `Parameters`, …) |
| `a.b[Key!=Foo].c` | The first entry whose `Key` **isn't** `Foo` |
| `a.b[Key=@x.y].c` | Compare with another value from the same log, e.g. `Members[OrganizationId!=@source_json.OrganizationId].UPN` = the chat member from another tenant |
| `a.b[*].c` | Every entry's `c`, as a list — pair with `::join_list` for `a; b; c` |
| `literal:Some Text` | A fixed value |
| `pathA::transformA\|\|pathB::transformB` | Try each candidate in order; first non-empty wins |
| `all:a.b` | Aggregate across every pasted record, joined as `a; b; c` |
| `a.b?guard.path` | Use `a.b` only when `guard.path` has a value (e.g. `TargetUserName?MemberSid` = the group, only on group-membership events) |
| `a.b?!guard.path` | Use `a.b` only when `guard.path` is **empty** |

### Transforms

`domain_from_email`, `azure_result`, `windows_auth_event_label`, `windows_auth_result`, `flatten_name_value_pairs` (Name/Value array → `Name1=Value1; …`), `flatten_name_value_json_string` (same, for a JSON-encoded string), `join_list` (list → `a; b; c`), `dash_blank` (`-`, `N/A`, `?`, `unset`, `4294967295` → blank), `user_or_blank` (also blanks machine accounts ending in `$`), `first_line` (first line of a multi-line value such as a Windows event `Message`), `cn_from_dn` (`CN=Jane Doe,OU=…` → `Jane Doe`), `ps_encoded_command` (decodes a PowerShell `-EncodedCommand` / `-enc` / `-e` argument found in the value), `program_from_cmdline` (`"C:\Program Files\x.exe" /s` → `C:\Program Files\x.exe`), `urls_and_ips` (every URL and IPv4 written in a value, `a; b`). Add more in `TRANSFORMS` in `parser_core.py`.

### Sharing

**Export Profile(s)** writes the selected profiles (or all) to JSON; a teammate uses **Import Profile(s)** and is asked before an existing profile with the same id is overwritten. Templates and Notes have the same Export/Import.

---

## 4. Templates and placeholders

The **Templates** tab is one list of every reusable text in the app, filtered by type:

| Type | Used by |
|---|---|
| **ESC** / **FP** ticket templates | Workspace → Insert Filled Template (6 starters) |
| **Query – KQL / LEQL** | Query tab (57 starters, grouped by what they look up: user, email, IP, host, hash, domain, URL) |
| **AI prompts** | Ask AI starting questions (with a "structured answer" option) |
| **AI Instruction** (2 fixed entries) | The header and answer format Ask AI opens with; editable, with **Restore Default** |

Templates can use any baseline field, any field from the parsed profile (`#geoip_city`, `#process_sha256`, …), any field you added in Mappings, and `#analysis`. Export/Import writes one JSON file covering all types; imports match by name and ask before overwriting.

---

## 5. Query tab

Gives you ready-to-copy KQL (Sentinel / Defender) and LEQL (Rapid7) queries for a value.

1. Add one or more values:
   - right-click a value anywhere (a parsed field in Workspace, selected text, an Investigate result) → **Send to Query**;
   - type or paste a value at the top and press Enter. The type is detected; pick it from the dropdown if the guess is wrong (e.g. a plain name that is a host, not a user);
   - **From Workspace** adds every user, host, IP, hash, URL and domain from the log parsed in Workspace.
2. Each value gets its own **tab** (up to 12; the oldest closes first). Click a tab to list every query that fits that value, already filled in. Only the selected value's queries are drawn, which keeps the tab quick with many values. **✕** closes a tab, and sending a value that's already there switches to its tab.
3. **All N** — with two or more values of one kind (the IPs from a Sentinel entity table, say) an **All 3 IPs** tab comes first. Its queries test every value at once: KQL `IPAddress == "{ip}"` becomes `IPAddress in ("a", "b", "c")` (`=~` → `in~`, `has` → `has_any`, `!=` → `!in`); other operators become `(A startswith "a" or A startswith "b")`; `search "{value}"` becomes `search "a" or "b"`. LEQL `a = "{ip}"` becomes `a IN ["a", "b"]` and other operators `(a ICONTAINS "x" OR a ICONTAINS "y")`. A placeholder only one of the values fills (one email among plain names) is left unfilled, so a query never looks like it covers them all when it doesn't. **Send all N to Query** opens this tab.
4. **Show: All / KQL / LEQL** and **Filter** narrow the list. **Copy** (or double-click a query) copies it.

**Which queries are listed.** A query template is shown for a value when that value fills at least one of its placeholders (so a host-only query never appears for an IP):

| Placeholder | Filled with |
|---|---|
| `{user}` | the user as given (UPN, `DOMAIN\name` or name) — also filled by an email address |
| `{username}` | just the name: `jdoe` from `jdoe@contoso.com` or `CONTOSO\jdoe` |
| `{email}`, `{email_domain}` | an email address / UPN, and the part after the `@` |
| `{host}` | a host name |
| `{ip}` | an IP address |
| `{hash}` | any file hash; `{md5}`, `{sha1}`, `{sha256}` only when the hash is that kind |
| `{domain}`, `{url}` | a domain (also taken from a URL), a full URL (defanged URLs are refanged) |
| `{value}` | the value exactly as given, any type |

A value placed right after a quote is escaped for that quote, so `CONTOSO\jdoe` inside `"..."` stays valid. A placeholder written without quotes, like `where(account=#account)`, gets double quotes added, so a value with spaces (`Jane Doe`) stays one value. Numbers, and placeholders that are part of something longer (a `/regex/`, a file path, `#host.contoso.com`), are left as they are. Older field placeholders (`#src_ip`, `#user`, `#host`, `#process_sha256`) still work. Anything the value can't fill (another kind of value, or a log field such as `#parent_process`) is left in the query, highlighted, and named next to the query title ("needs #parent_process - fill in by hand"). A `#` followed by a digit (`#1234`) is plain text.

**Starter queries.** 57 ship with AlertForge. LEQL labels name the Rapid7 log set to run them against in brackets. Rapid7 field names vary between log sets, so review each query before running it. On an existing install they're added automatically, once, the first time the new version opens the database (tracked with SQLite's `user_version`): old starter queries you never edited are replaced, and anything you wrote or changed is kept. A starter you delete afterwards stays deleted. Edit queries in the Templates tab (**Edit Queries** jumps there).

The logic lives in `alertforge/queries.py` (no UI; tested in `test_plugins.py`).

---

## 6. Investigate tab (Rapid7 / IR Agent)

The IR Agent correlation engine runs inside AlertForge as a built-in plugin (`alertforge/builtin/ir_agent/`) — no separate app or server.

### Running a search

1. Pick a **client**, enter an **entity** (IP, email, username, hostname or hash) — or right-click a value anywhere and choose **Send to Investigate**, which also **selects the most likely client** (it leaves the client as it is when there's no clear answer). The guess uses only local information:
   - **Past searches.** After every search, the client and every user, email, host and IP found in its logs go into `plugin_data/investigate/client_history.json`. Existing reports are read once to start it off, using only the top of each file. An entity seen for one client is strong evidence. One seen for several clients (a shared Microsoft IP, say) counts for less, and a tie gives no guess. A searched entity is only remembered if the search actually found it, so a search run under the wrong client teaches nothing.
   - **Learned patterns:** email domains, FQDN suffixes, Windows domains (`CONTOSO\user`) and host name prefixes seen for a client.
   - **The client's name** in the value's email domain, host name or Windows domain (`kim@northwindtraders.com` → Northwind Traders). Free-mail domains never count.
   - **The Workspace alert** (e.g. its user's domain), at lower weight, but only when the value itself gives no clear answer.

   Values sent from the Investigate results table keep the client just searched. Turn guessing off in Settings → IR Agent.
2. Pick what to search. Categories are chosen from the entity type and can be changed:

   | Category | Rapid7 log sets | Default for |
   |---|---|---|
   | User | Ingress / SSO Authentication, Cloud Service (Admin) Activity, AD Admin Activity, Asset Authentication, VPN, File Access / Modification, Third Party Alert, Windows Event Log Deletion | emails, `DOMAIN\user` |
   | Host | Asset Authentication, Firewall, DHCP, DNS, Virus / Malware alerts, IDS, File Access / Modification, Log Deletion, Host To IP | plain names (with User) |
   | Network / IP | Firewall, DNS, DHCP, Web Proxy, VPN, Ingress Authentication, IDS, Host To IP | IP addresses |
   | Process | Endpoint Activity (very high volume; kept 7 days in Rapid7) | file hashes |
   | All | Everything the client has | |

   Raw Log and Unparsed Data are always searched. The mapping lives in `plugin_data/investigate/log_categories.json` (Settings → IR Agent → Edit Search Categories).
3. Pick a time range and **Run Search**. Batches of log sources run in parallel (4 at a time, with retry on rate limiting); progress shows live and **Cancel** stops the search.

### Results

- **Executive Summary** — copy it or insert it into Analysis / Output. It's also offered to Ask AI as context.
- **Entities Found** — every IP, email, user and host in the matching events; right-click any of them.
- **Open Full Report** — the analyst report (HTML) in `plugin_data/investigate/reports/`.
- **Open Client Report** — the Account Activity Summary, saved next to it as `…_client.html`.

### The full (analyst) report

Executive summary and notable patterns, all entities seen, matched log sources, a filterable chronological timeline, the raw events (first 2,000; every event stays in the timeline), and an **Associated Entities** appendix.

Notable patterns include: sign-ins from more than one IP, or from more than one state/region or country (neighboring towns aren't flagged), deleted security-related emails, activity bursts, sign-ins to many destination hosts, and explicit-credential logons (Windows 4648) from one machine to another.

### The client report (Account Activity Summary)

A read-only summary of everything the account did across all searched sources — the access and actions available to anyone using it. Plain language, no raw logs or log source names, nothing to edit; use the browser's Print to make a PDF.

- **Activity found** — each kind of action marked *Found*, *None found* or *Not in data searched*.
- **Notable events**, **Access** (sign-in locations, providers, devices, failures), **Email** (counts, distinct messages accessed, most frequent sent subjects, rule changes), **Files** (downloaded, shared, most used), **Other apps**, **Associated entities**, a daily activity chart and the scope.
- Only the account's **own** activity is described. Records that merely mention it (mail someone else sent) are counted, not described.

### Associated entities

Shared by both reports (`collect_associated()` in `client_report.py`). Deliberately **not** called indicators of compromise — nothing in the data says they belong to an attacker.

- **Included:** public IPs the account signed in from (location, provider, successful/failed counts, first/last seen), senders of email blocked as malicious for the account, file hashes in its activity.
- **Excluded:** private, loopback, link-local, CGNAT and placeholder addresses (`10.x`, `127.0.0.1`, `0.0.0.0`…), the account itself, other people in its email, internal host names, and the client IP on individual email/file actions (in real data these are almost all Microsoft or cloud-service servers).

### Clients and API keys

Settings → IR Agent: add a client with its Rapid7 Organization API key (region and Org ID are detected), remove one, or **Import from IR Agent Folder** to bring over a standalone IR Agent's `clients.json`. Keys go to Windows Credential Manager; `plugin_data/investigate/clients.json` holds only names, Org IDs and regions.

---

## 7. Ask AI

1. Choose a provider in Settings → AI: **Anthropic**, **OpenAI**, or **Local** (Ollama or any server with the same `/api/chat` API).
2. Choose what context to include: the incident's logs/analysis, the parsed fields, and/or the last Investigate summary.
3. Pick a starter prompt or write your own, then **Build Request**. Everything is run through the same sanitizer as the Sanitize tab and shown in an editable box.
4. **Send to AI** sends exactly what's in that box — nothing leaves the machine before that.

- Follow-ups continue the conversation (the history is re-sent each turn; a token estimate is shown). It resets when another incident is loaded or via **New Conversation**.
- **Triage this alert** asks for a VERDICT / CONFIDENCE / EVIDENCE / GAPS / NEXT STEPS answer, so you can insert just the verdict or just the next steps.
- **Insert into Analysis / Output** and **Save as Note** always append. `REDACTED` placeholders in inserted text are highlighted for you to fill in by hand.

---

## 8. Incidents, Notes, Sanitize, Text Tools

**Incidents** — save and reload the whole workspace (logs, analysis, output, fields). Titles are generated from the log and can be renamed; a renamed title is kept on later saves. Statuses: Open, Escalated, Closed, False Positive. Search across content and filter by status.

**Notes** — searchable KB notes with bold / italic / underline / strike / heading formatting. Search hits are highlighted in the open note. Copying a note copies plain text. Export/Import to share.

**Sanitize** — redacts emails, IPv4/IPv6, domains (validated against known TLDs), host names (computer-name conventions like `WORKSTATION-07`, not every hyphenated word), Windows SIDs, MAC addresses and account names (each toggleable).
- Usernames and hosts are also taken from known JSON fields (`user`, `source_user`, `destination_account`, `hostname`, `process.username`, …) and every other occurrence of that value is redacted too.
- Every category becomes the same word, `REDACTED`, so nothing about the original survives; the summary still counts distinct values per category. Redactions are highlighted green.
- JSON key names are never redacted. A saved **Custom Find/Replace** list handles company names and codenames, applied before the detectors.
- It's best-effort — review the output before sharing.

**Text Tools** — tick operations and **Apply**: Base64 decode, from hex, URL decode, **UTC time to PT / MT / ET**, **Extract Entities (by type)** (an entity table grouped as *IP addresses (9) / Accounts (1)*, or IPs, emails, URLs and hashes found in any text), extract emails / IPs / file names and paths, remove extra whitespace, sort, remove duplicates (case-insensitive), defang. They always run in the same order (decode → extract → clean up → defang), and multiple extract options combine their results.

**UTC time conversion** finds every timestamp in the text and shows it in Pacific, Mountain (Denver, which observes DST) and Eastern time. Formats read: ISO 8601 with any fraction or offset (`2026-11-30T09:08:47.6996324Z`, `2026-11-30 09:08:47`, `…-05:00`), US `11/30/2026, 9:08:47.699 AM` (Sentinel), `Nov 30, 2026 9:08:47 AM`, `30 Nov 2026 09:08:47 GMT`, and 10/13-digit epoch values on their own line. No zone means UTC. US daylight-saving rules are computed directly, so no time zone database is needed on Windows; this was checked against Python's `zoneinfo` for every hour around each change from 2020 to 2030. Sending text that is only timestamps to Text Tools runs the conversion automatically.

---

## 9. Right-click actions, ServiceNow and plugins

Right-click a value in the parsed-field tables, any text box (the selection, or with nothing selected the IP / email / hash / URL / domain under the cursor), or a plugin's table. Every parsed field and every selection gets a menu: values that aren't a recognized indicator (a process name, command line, event ID, ticket number) are offered as **Text**.

| Action | For |
|---|---|
| Send to Query | Any value (text gets the keyword searches) |
| Send all N to Query / Copy one per line | A field with several values, or a highlighted block that is an entity table or a list of IPs / emails / URLs / hashes (one per line or comma/semicolon separated). Each value gets its own Query tab, up to 12, plus an **All N** tab with every value in one query |
| Send to Text Tools | Any highlighted text (any length, several lines too), and parsed fields that are text or URLs. Base64 (e.g. a PowerShell `-enc` payload) or URL-encoded text is decoded straight away |
| Send to Investigate | IPs, emails, users, hosts, hashes, domains, URLs |
| Copy value / Copy defanged | Any value / IPs, URLs, domains, emails |
| Look up on VirusTotal | IPs, hashes, URLs, domains |
| Look up IP location | Public IPs (opens iplocation.net by default; private/internal addresses are skipped) |
| Search on Google (or your chosen engine) | Any value |
| Search in ServiceNow | Any value, including ticket numbers |

**Search in ServiceNow** opens a keyword-filtered ticket list in your browser using your existing sign-in — no API access. Configure in Settings → ServiceNow: instance, ticket table (`sn_si_incident`, `task` or `incident`), interface (Next Experience or Classic) and an optional list view. A **Custom search URL** with `{instance}` and `{value}` overrides the built-in link.

**Web search** opens a browser search for the value. Pick the engine in Settings → Web Search: Google (default), Bing, DuckDuckGo, Brave, or **Custom** with any search URL containing `{value}`. The menu item names the engine. The same page sets the **IP location lookup** address (default `https://www.iplocation.net/ip-lookup?query={value}`). Whatever you search goes to that site, so don't search client names or other sensitive values.

**Plugins** — tabs, right-click actions, settings pages and event listeners can come from plugins. Built-ins live in `alertforge/builtin/`; drop-ins go in `integrations/`. **View → Plugins** lists them, turns them off (applies on restart) and shows load errors. One broken plugin never stops the app. See [PLUGINS.md](../PLUGINS.md).

---

## 10. Settings, secrets and app behavior

- **Settings** — one dialog: a page per plugin with settings (IR Agent, ServiceNow, …) plus AI.
- **API keys** (AI providers, Rapid7 clients) are stored in Windows Credential Manager via `keyring` (`secrets_store.py`), so copying or sharing the app folder can't leak them. Keys from older versions are moved there on first launch. If the store isn't available, saving a key fails rather than falling back to plain text. This doesn't protect against malware running as your Windows user — a spend limit on AI keys is the backstop.
- **Show/Hide Tabs** (View menu) — hidden tabs keep their content; the choice persists. Workspace can't be hidden.
- **Backup / Restore Database** (File menu) — copies or replaces `alertforge.db`.
- **Dark mode** (default), **font size** (A− / A+, Ctrl+− / Ctrl+= / Ctrl+0) across the whole app.
- **Resizable** down to 640×480; toolbars wrap instead of disappearing, so it works side by side with a browser.
- **Right-click edit menu** (cut / copy / paste / select all, undo / redo) in every text box.

---

## 11. Files and where data lives

| Path | Contents | Shared / committed? |
|---|---|---|
| `alertforge.db` | Templates, incidents, notes, sanitize keywords, dictionary | No — your data |
| `app_settings.json` | Hidden tabs, plugin settings, AI provider/model | No — per analyst |
| `field_mappings.json` | Log profiles | Yes |
| `plugin_data/investigate/` | IR Agent clients (no keys), search categories, reports | No |
| `integrations/` | Drop-in plugins | Optional |
| Windows Credential Manager | API keys | Never in files |

All of these sit next to `app.py` (or `AlertForge.exe`). On first run the database is created and seeded with starter templates and queries. A `soc_notes.db` from the app's old name is copied over automatically.

---

## 12. Building and testing

### Build the .exe

```
pip install -r requirements.txt
build.bat
```

PyInstaller produces `dist\AlertForge.exe` (`--onefile --windowed`) and copies `field_mappings.json` next to it. It bundles the plugin framework, `requests`, `keyring` and the spell-check dictionary. Build on Windows (PyInstaller doesn't cross-compile).

### Tests

```
python test_parser.py     # parser, transforms, placeholders, sanitizer, text tools, spell-check, database
python test_plugins.py    # plugin framework, entity detection, IR Agent engine, reports, ServiceNow links
```

Both run without a GUI, network or API keys. The sample logs in `test_parser.py` are sanitized (placeholder names, GUIDs and documentation-range IPs). The Investigate/report tests need `requests` and `tkinter` and are skipped without them.
