# AlertForge Changelog

Newest version at the top. One short line per change — no need for detail,
just enough for the team (and future you) to know what's different.

## Unreleased
- Query: with two or more values of one kind (e.g. a Sentinel entity table's IPs) an "All N" tab lists each query once, testing every value (KQL in / in~ / has_any or or-ed tests; LEQL IN [...] or OR-ed tests). Send all N to Query opens it.
- New log profiles: PowerShell Script Block (4104) and PowerShell Command (4103). The script block is kept whole; URLs/IPs written in a script and any -EncodedCommand are pulled out into their own fields; 4103's ContextInfo is split into Host Application, Command Name, User and more.
- Workspace: long or multi-line field values show as one shortened line; right-click the row > View full value to read the whole value with its formatting, copy it or send it to Text Tools.
- New log profiles: Linux Audit Event (auditd) and Linux Syslog. Syslog lines and key=value text are parsed whether pasted raw or inside a forwarder's "message" (Chronicle LINUX_OS); auditd's nested msg='...' is opened up, hex values decoded, and sshd login lines give user, source IP, port and result.
- New log profile: Windows Security Event (NXLog / Bindplane) - logons (4624/4625), process creation (4688), account changes (4720...) and group membership (4728/4732/4756) with user, group, member (name from its DN), source IP, logon type and more. Fills the same #source_user / #group / #target_account / #action names as the Rapid7 AD profile, so existing templates work for both.
- Parser: logs a forwarder wrapped as JSON text inside "message" (NXLog, Bindplane, Rapid7 raw logs) are unwrapped automatically; pasting only the escaped text (\"EventID\"...) or a cut-off copy is unescaped. Mappings gain 'path?guard' / 'path?!guard' and the dash_blank, user_or_blank, first_line and cn_from_dn transforms.
- Workspace: Parse Logs reads alert text copied from a Sentinel/Defender incident page - its Entities table (value + type per line) fills Source IP, User, Host and entity fields (URLs, files, hashes...), plus the alert name and description.
- Right-click a field or highlighted block with several values (an IP list, an Entities table): Send all N to Query, Send to Text Tools (grouped by type) or Copy one per line. Query > From Workspace also splits multi-value fields. The Query tab now holds 12 values and its tabs wrap to the window width.
- Text Tools: "Extract Entities (by type)" groups an Entities table's values, or the IPs, emails, URLs and hashes in any text.
- Copy Output now checks the write-up first: unfilled template values, REDACTED / XXXX / <placeholder> stand-ins, and copy/paste artifacts (a repeated paragraph or sentence, e.g. a template inserted twice). If any are found, a popup lists them and asks "Copy anyway?"; No highlights them in the output instead.
- Text Tools: "UTC Time to PT / MT / ET" converts every UTC timestamp in the text (ISO 8601 with any fraction or offset, Sentinel's 11/30/2026, 9:08:47.699 AM, "Nov 30, 2026 ...", epoch seconds/ms) to Pacific, Mountain and Eastern time with daylight saving. Highlighting a timestamp and choosing Send to Text Tools converts it straight away.
- Entra profile: Teams chat events (e.g. ChatCreated from an external tenant) now parse the external sender (#chat_external_user, #chat_external_upn), their domain and tenant (#chat_external_domain, #chat_external_tenant), the internal user (#chat_internal_user, #chat_internal_upn), all members, the chat type and whether external users are present. Operation now also reads O365's "Operation" field.
- Mappings path syntax: [Key!=value] (first entry that doesn't match), [Key=@other.path] (compare with another value from the same log) and [*] (every list item, for ::join_list).
- Query tab: each value is now a clickable tab showing just its queries (before, clicking a value did nothing and every value's queries were drawn at once). Much quicker with several values: only the selected tab's queries are built, and query boxes start at their final height.
- Right-click an IP > Look up IP location opens its geolocation page (iplocation.net by default; any site with {value} can be set in Settings > Web Search). Private and internal addresses are skipped with a note.
- Investigate: Send to Investigate now selects the most likely client. The guess uses past searches (where the user, IP, host, email domain or host name prefix was seen; existing reports are read once to start), client names in email domains or host names, and, only if those don't settle it, the alert open in Workspace. It leaves the client alone when unsure or tied; turn it off in Settings > IR Agent. Tested on 20 real past reports: 11 right, 0 wrong, 9 left to the analyst.
- Investigate: status messages wrap onto their own line instead of being cut off.
- Query tab: placeholders written without quotes (e.g. where(account=#account)) now get quotes added when filled, so values with spaces such as display names no longer break the query.
- Workspace: an alert can have several logs. "+ Log" next to Paste Logs adds a tab (up to 5); Log 1 / Log 2 chips switch, each with its own text, profile and Extracted Fields. Pasting several logs into one box and clicking Parse Logs offers to split them (previously only the first was parsed, and back-to-back pretty-printed logs had their fields mixed). Templates fill from the log you're viewing; Ask AI, Query > From Workspace and saved incidents include all of them.
- Right-click on an IP field that includes a port (e.g. OfficeActivity ClientIP 203.0.113.9:51234) now uses just the IP.
- Right-click > Send to Text Tools for any highlighted text (any length, multi-line too) and for text/URL parsed fields. Base64 (e.g. a PowerShell -enc payload) and URL-encoded text are recognized and decoded straight away; hashes and ordinary words are never mistaken for Base64.
- Right-click works on any value: parsed fields and selected text that aren't an IP / user / host / hash etc. (process names, command lines, ticket numbers) now get a menu as "Text", with Copy value, Search in ServiceNow, web search and Send to Query (keyword searches).
- New right-click "Search on Google" for any value. The search engine is a setting (Settings > Web Search): Google, Bing, DuckDuckGo, Brave, or a custom search URL.
- Plugin API: EntityType.TEXT for values that aren't an indicator; an action's label can be a function (read each time the menu opens).
- New example plugin examples/sop_checklist (SOPs tab: match the parsed alert to an SOP, work through it as a checklist with queries filled in) and docs/SOP_PLUGIN_BRIEF.md, the plan and SOP file format for bringing SOPBuddy into AlertForge.
- Plugin API: added get_raw_log(), send_to(tab_id, entity) and list_query_templates(); fill_query / entity_values are exported from alertforge.api.
- Plugin text boxes no longer re-apply the whole theme each time one is created, and boxes a plugin has removed no longer break theme or font-size changes.
- Query tab reworked: instead of pasting a log, send it a user, host, IP, hash, domain or URL (right-click > Send to Query, type one in, or From Workspace) and it lists every matching KQL and LEQL query already filled in, each with a Copy button. Each value gets its own tab; filter by KQL / LEQL or text. A query that also needs something the value can't fill (e.g. #parent_process) is still listed, with the missing part highlighted.
- Query templates now use entity placeholders ({user}, {username}, {email}, {host}, {ip}, {hash}, {sha256}, {domain}, {url}, {value}...); older #field templates keep working.
- 57 starter queries (was 14) covering users, email, IPs, hosts, hashes, domains and URLs. Existing installs get them automatically on first launch; only the old starters you never edited are replaced.
- Added the MIT license.
- Reports are now company-agnostic: removed the company logo, name (header, footer, printed page header/footer) and brand colors from the full and client reports; both use a neutral slate/blue palette.
- Workspace: in Extracted Fields, fields that parsed with a value are listed first and empty fields below them.
- Investigate: new Client Report (Account Activity Summary) - a read-only summary of everything the account did across all sources in the period (sign-ins, email, files, account changes, notable events, indicators), i.e. what anyone using the account could have done. No raw logs or log source names.
- Investigate: the full report's IOC appendix is now "Associated Entities" (and "Affected Entities" is "All Entities Seen") - nothing in the data says these belong to an attacker. It now lists only the account's public sign-in IPs (with location/provider and success/failure), malicious senders blocked for it, and file hashes. No more localhost/private/0.0.0.0 addresses, coworkers' emails or internal host names.
- Investigate: full reports now embed at most 2,000 raw events (were hundreds of MB on big searches); every event is still in the timeline.
- Investigate: fixed events showing "(no timestamp)" and sorting first; fixed "? -> unknown" in the explicit-credential (4648) summary line.
- Right-click any value > Search in ServiceNow opens matching tickets in your ServiceNow instance (Next Experience or Classic links); set the instance, ticket type and list view in Settings > ServiceNow.
- IR Agent is now built into AlertForge: the Investigate tab runs searches itself (no separate IR Agent app to start), shows live progress, can be cancelled, and lists every entity found.
- Investigate: choose what to search (User / Host / Network-IP / Process / All), picked automatically from the entity; reports are saved under plugin_data/investigate/reports.
- IR Agent clients are managed in Settings > IR Agent; API keys live in Windows Credential Manager. Clients from an existing IR Agent folder are imported automatically on first launch (or via Import from IR Agent Folder).
- Right-click "Send to": right-click a value anywhere (parsed fields, text boxes, Investigate results) to send it to another tab, copy it defanged, or look it up on VirusTotal.
- Plugin system: tabs, right-click actions and settings can come from plugins; drop-in plugins go in an integrations folder (see PLUGINS.md). View > Plugins lists them and shows load errors.
- New dependency: requests (pip install -r requirements.txt before rebuilding).
- Each tab now opens with a short one-line description of what it's for.
- UI consistency pass across every tab: shorter tab names (Workspace, Query, Sanitize, Mappings) so labels are no longer cut off; long help paragraphs replaced with hover ⓘ icons; list + editor tabs (Templates, Notes) share one layout with list actions under the list; button groups use even grids instead of ragged wrapping rows; matching section headers; entry fields stretch instead of running off the edge; Investigate and Ask AI input boxes now follow dark mode.
- Ticket template categories are now shown as ESC and FP (was Escalation / False Positive). The Template dropdown on Incident Workspace now keeps its popup inside the app window so long template names are no longer cut off.

## v1.2 — 2026-10-13
- Added an Ask AI tab: ask questions about a sanitized incident (logs/analysis, parsed fields, and/or the last Investigate summary) using Anthropic, OpenAI, or a locally hosted model (Ollama) - configurable in Settings > AI. Nothing is sent until you review (and can edit) the exact sanitized request first.
- Ask AI: follow-up questions continue the same conversation (resets per incident or via New Conversation), a "Triage this alert" template returns a structured verdict/evidence/next-steps answer, and responses can be inserted into Analysis, Output, or saved as a Note (REDACTED placeholders are highlighted for you to fill in).
- Templates tab now holds every kind of template in one list with a Type filter: ticket templates, query templates (KQL/LEQL), AI prompts, and two editable AI instruction entries (header and structured-answer format, with Restore Default). Ask AI's prompts and opening wording are now editable and extendable there.
- Query Builder's "Manage Query Templates" panel moved into the Templates tab; Query Builder now just parses, picks and fills a query.
- Template Export/Import now uses one unified file covering all types (older templates-only and query-templates-only files still import).
- AI API keys are now stored in Windows Credential Manager instead of app_settings.json (existing keys move automatically on first launch). Requires the `keyring` package - run `pip install -r requirements.txt` before rebuilding.
- Ask AI: the free-text question box is now sanitized too, like every other part of the request.
- Fixed JSON parsing of logs that mix already-escaped backslashes (e.g. CONTOSO\\user) with other text, which could cause sanitizing to miss JSON field values.
- Settings and Show/Hide Tabs dialogs now open centered over the app window instead of sometimes on another monitor.

## v1.1 — 2026-10-09
- Added View menu > Show/Hide Tabs... to hide tabs you don't use; choice is remembered between launches.
- Added an Investigate tab: launch or run an IR Agent correlation search and see the Executive Summary without leaving AlertForge.
- Added a progress indicator (busy animation + elapsed time) to the Investigate tab while a search is running.
- Added a consolidated Settings dialog (Settings menu) for app-wide configuration, starting with the IR Agent section.

## v1.0 — 2026-10-08
- Initial release to the team.
