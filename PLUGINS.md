# Writing AlertForge plugins

A plugin adds things to AlertForge without editing `app.py`:

- **Tabs**, which can also *receive* values sent from elsewhere ("Send to Investigate")
- **Right-click actions** for values like IPs, users, hosts, hashes and URLs
- **Settings**, shown on the plugin's own page in Settings (secrets go to Windows Credential Manager)
- **Event listeners**, e.g. run something whenever a log is parsed

The built-in IR Agent tab, Search in ServiceNow, Web Search, and the Copy / Defang / VirusTotal right-click
items are plugins themselves (`alertforge/builtin/`), so they're good worked examples -
`servicenow.py` is the simplest one with settings.

## Where plugins go

| Kind | Location |
|---|---|
| Built-in (ships with AlertForge) | `alertforge/builtin/`, listed in `alertforge/builtin/__init__.py` |
| Drop-in (yours or a teammate's) | `integrations/<name>/plugin.py` or `integrations/<name>.py`, next to `app.py` / `AlertForge.exe` |

**View > Plugins...** lists what loaded, lets you turn plugins off (applies on restart), shows any
plugin that failed to load and why, and opens the integrations folder. A broken plugin never stops
AlertForge from starting.

> Plugins are ordinary Python code running with your Windows permissions. Only add plugins from
> people you trust, and read them first.

## The smallest useful plugin

`integrations/abuseipdb/plugin.py`:

```python
from alertforge.api import Plugin, EntityType, Setting

class AbuseIPDB(Plugin):
    id = "abuseipdb"                      # stable, lowercase, unique
    name = "AbuseIPDB"
    description = "Open an IP's AbuseIPDB page."

    def register(self, ctx):
        self.ctx = ctx
        ctx.add_action("Look up on AbuseIPDB", self.lookup, accepts=[EntityType.IP])

    def lookup(self, entity):
        self.ctx.open_url(f"https://www.abuseipdb.com/check/{entity.value}")
```

Restart AlertForge, right-click an IP anywhere (a parsed field, Analysis, a Note, the
Investigate results) and the new item is there.

## Entities

Everything right-clickable is an `Entity(type, value, source)`. Types (`EntityType`):
`IP`, `EMAIL`, `USER`, `HOST`, `HASH`, `URL`, `DOMAIN` (the indicator types, `EntityType.ALL`), plus
`TEXT` for any other value - a process name, command line, event ID or ticket number.

- **Parsed field tables** (Workspace, Query): typed from the field name (`src_ip` → IP, `user` → User
  or Email, `host` → Host, `*sha256*` → Hash…) - see `alertforge/entities.py`.
- **Text boxes:** the selected text, or with nothing selected, the IP / email / hash / URL /
  domain under the cursor. A plain word is only treated as a user/host if you select it.
- Anything that isn't a recognized indicator (a free-text parsed field, a selected phrase) becomes
  `TEXT`, so it can still be copied and searched.
- An action with `accepts=[]` is offered for every type, including `TEXT`. List the types you want
  to leave `TEXT` out.
- An action's label can be a function instead of a string; it's called each time the menu opens.
  `web_search.py` uses this so the menu says "Search on Bing" when Bing is the chosen engine.

## Adding a tab that can receive entities

```python
def register(self, ctx):
    self.ctx = ctx
    ctx.add_tab("Lookups", self.build_tab,
                intro="One-line description shown at the top of the tab.",
                accepts=[EntityType.IP, EntityType.DOMAIN],
                receive=self.receive,
                after="query")            # tab id to place it after

def build_tab(self, parent):              # parent is an empty ttk.Frame
    ui = self.ctx.ui
    ui.section_header(parent, "Lookups", info="Hover help text")
    self.box = ui.text_box(parent, height=10)   # follows dark mode + font size
    self.box.pack(fill="both", expand=True, padx=8, pady=8)

def receive(self, entity):                # right-click > "Send to Lookups"
    self.box.insert("end", f"{entity.label}: {entity.value}\n")
```

Built-in tab ids for `after`: `workspace`, `templates`, `query`, `investigate`, `ask_ai`,
`incidents`, `notes`, `sanitize`, `texttools`, `mapping`. Your tab's `id` defaults to the plugin id
and is what **View > Show/Hide Tabs** remembers.

`ctx.ui` helpers: `section_header`, `info_icon`, `button_grid`, `wrap_toolbar`, `text_box`, and
`attach_entity_menu(tree, resolve)` to give your own `ttk.Treeview` the same right-click
"Send to" menu (`resolve(row_id)` returns an `Entity` or `None`).

## Settings and secrets

```python
from alertforge.api import Setting

class MyPlugin(Plugin):
    settings = [
        Setting("base_url", "Server address", default="https://example.local"),
        Setting("api_key", "API key", kind="secret", help="Stored in Windows Credential Manager."),
        Setting("timeout", "Timeout (seconds)", default="30"),
    ]
```

These appear on a page named after your plugin in **Settings**. Read them with
`ctx.get_setting("base_url")` and `ctx.get_secret("api_key")`. Kinds: `text`, `folder`, `file`,
`choice` (with `choices=[...]`), `bool`, `secret`. Settings are stored per plugin in
`app_settings.json`; secrets never touch a file. For a custom settings UI, override
`build_settings(self, ctx, parent)` and return a function to run on Save (see the IR Agent plugin).

`ctx.data_path("name.json")` gives your plugin its own file in `plugin_data/<plugin id>/`.

## Slow work (API calls, searches)

Never block the UI thread. Use:

```python
def work(progress):                 # runs on a worker thread - no Tkinter calls in here
    progress("Calling the API...")
    return requests.get(url, timeout=30).json()

def done(result, error):            # back on the UI thread
    if error:
        self.ctx.show_error("Lookup failed", str(error))
    else:
        self.box.insert("end", json.dumps(result, indent=2))

self.ctx.run_in_background(work, done, on_progress=self.status_var.set)
```

## Everything a plugin can call (`ctx`)

| Method | What it does |
|---|---|
| `add_tab(label, build, *, id, intro, accepts, receive, after)` | Add a tab |
| `add_action(label, run, *, accepts)` | Add a right-click action; `run(entity)` |
| `on(event, callback)` | `"log_parsed"` (fields dict), `"incident_loaded"` / `"incident_saved"` (incident id) |
| `get_parsed_fields()` / `get_log_profile()` | The current Workspace parse |
| `get_raw_log()` | The text pasted in the Workspace log box |
| `send_to(tab_id, entity)` | Same as right-click > Send to: `"query"` or a plugin tab id such as `"investigate"` |
| `list_query_templates(syntax="")` | The analyst's KQL/LEQL query templates (read-only) |
| `insert_text("analysis" \| "output", text)` | Append to the Workspace boxes |
| `show_tab(tab_id)` | Switch to a tab |
| `share_with_ask_ai(label, text)` | Offer text as optional context in Ask AI |
| `get_setting` / `set_setting` / `get_secret` / `set_secret` / `secrets_available` | Per-plugin storage |
| `data_path(name)` | Path for a plugin data file |
| `run_in_background(work, on_done, on_progress)` | Background work |
| `copy_to_clipboard`, `open_url`, `show_info`, `show_error`, `ask_yes_no` | Small conveniences |
| `ui` | Tkinter helpers (see above) |

`alertforge.api` also exports `entity_values(type, value)` and `fill_query(body, values)`, the same
placeholder filling the Query tab uses (`{user}`, `{username}`, `{email}`, `{host}`, `{ip}`, `{hash}`,
`{sha256}`, `{domain}`, `{url}`, `{value}`...; see `alertforge/queries.py`). `fill_query` returns `None`
when the value can't fill every placeholder.

Only `alertforge.api` is the supported contract (`API_VERSION` = 1). Anything else in AlertForge can
change between versions.

## Packaging notes

The built `AlertForge.exe` bundles Python and these packages, which drop-in plugins can import:
the standard library, `requests`, `keyring`, and the whole `alertforge` package. A plugin that needs
anything else only works when AlertForge is run from source with that package installed.
