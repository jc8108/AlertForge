"""IR Agent plugin - Rapid7 InsightIDR correlation searches, inside AlertForge.

This used to be a separate Flask app that AlertForge called over HTTP. The
search/report engine (correlation_engine.py, rapid7_client.py) now runs
in-process, so there's no server to start, progress is real ("batch 3 of
6"), searches can be cancelled, and found entities come back as data you can
right-click and send elsewhere.

Data lives in plugin_data/ir_agent/ next to alertforge.db:
  clients.json          client name, org ID, region - NO API keys
  log_categories.json   search categories (edit freely)
  reports/              saved HTML reports
  client_history.json   what past searches found per client (for guessing the client)
API keys are kept in Windows Credential Manager, one per client.
"""

import json
import os
import shutil
import threading
import tkinter as tk
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tkinter import filedialog, ttk

from alertforge.api import EntityType, Plugin, Entity, Setting

from .client_guess import ClientHistory, best_guess, guess_client, searched_and_found

TIME_RANGES = (("3d", "3 days"), ("7d", "7 days"), ("14d", "14 days"), ("30d", "30 days"), ("custom", "Custom"))

# What an entity type searches by default (keys from log_categories.json).
ENTITY_CATEGORIES = {
    EntityType.IP: ["network"],
    EntityType.EMAIL: ["user"],
    EntityType.USER: ["user"],
    EntityType.HOST: ["host"],
    EntityType.HASH: ["process"],
    EntityType.DOMAIN: ["network"],
    EntityType.URL: ["network"],
}

# IR Agent bucket name -> entity type, for the "Entities found" table.
BUCKET_TYPES = (("ips", EntityType.IP), ("emails", EntityType.EMAIL),
                ("users", EntityType.USER), ("hostnames", EntityType.HOST))
MAX_ENTITY_ROWS = 300


def _engine():
    # Imported lazily so a missing `requests` package disables this plugin
    # with a clear error instead of breaking AlertForge's startup.
    from . import correlation_engine
    return correlation_engine


class ClientStore:
    """Client list (no keys) in a JSON file + keys in the credential store."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.path = ctx.data_path("clients.json")

    def load(self) -> list:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            clients = data.get("clients", []) if isinstance(data, dict) else []
            return [c for c in clients if isinstance(c, dict) and c.get("org_id")]
        except (OSError, ValueError):
            return []

    def save(self, clients: list) -> None:
        clean = [{"name": c.get("name", ""), "org_id": c["org_id"], "region": c.get("region", "")} for c in clients]
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"clients": clean}, f, indent=2)
        os.replace(tmp, self.path)

    def get_key(self, org_id) -> str:
        return self.ctx.get_secret(f"key.{org_id}") or ""

    def set_key(self, org_id, key) -> None:
        self.ctx.set_secret(f"key.{org_id}", key)

    def add(self, name, org_id, key, region="") -> None:
        clients = [c for c in self.load() if c["org_id"] != org_id]
        self.set_key(org_id, key)  # first: if this fails nothing is saved
        clients.append({"name": name, "org_id": org_id, "region": region or ""})
        clients.sort(key=lambda c: c["name"].lower())
        self.save(clients)

    def remove(self, org_id) -> None:
        self.save([c for c in self.load() if c["org_id"] != org_id])
        try:
            self.set_key(org_id, "")
        except Exception:
            pass

    def set_region(self, org_id, region) -> None:
        clients = self.load()
        for c in clients:
            if c["org_id"] == org_id:
                c["region"] = region
        self.save(clients)

    def import_from_ir_agent(self, folder) -> tuple:
        """Copy clients from a standalone IR Agent folder's clients.json,
        moving each API key into the credential store. Returns
        (imported_count, skipped_names)."""
        with open(os.path.join(folder, "clients.json"), encoding="utf-8") as f:
            data = json.load(f)
        existing = {c["org_id"] for c in self.load()}
        imported, skipped = 0, []
        for c in data.get("clients", []):
            if not isinstance(c, dict) or not c.get("org_id"):
                continue
            if not c.get("api_key"):
                skipped.append(c.get("name") or c["org_id"])
                continue
            if c["org_id"] in existing:
                continue
            self.add(c.get("name") or c["org_id"], c["org_id"], c["api_key"], c.get("region", ""))
            imported += 1
        return imported, skipped


class IRAgentPlugin(Plugin):
    id = "investigate"          # keeps the old tab id, so Show/Hide Tabs choices carry over
    name = "IR Agent"
    description = "Correlation searches across a client's Rapid7 InsightIDR logs, with an executive summary."
    version = "2.0"
    settings = [
        Setting("guess_client", "Guess the client for values sent here", kind="bool", default=True,
                help="When you Send to Investigate, pick the most likely client from your past searches "
                     "(where the user, IP, host or domain was seen) and client names in email domains or "
                     "host names. You can always change it before running the search."),
    ]

    def register(self, ctx):
        self.ctx = ctx
        engine = _engine()   # fail registration (shown in View > Plugins) if the engine can't load
        self.engine = engine
        self.store = ClientStore(ctx)
        self._configure_engine_paths()
        self.cancel_event = None
        self.running = False
        self.last_report_path = None
        self.last_client_path = None
        self.import_note = self._auto_import_from_old_ir_agent()
        # What past searches found per client - the basis for guessing the
        # client when something is sent here (see client_guess.py).
        self.history = ClientHistory(ctx.data_path("client_history.json"))
        self._learned = None
        self._history_busy = False
        self._history_pending = []

        ctx.add_tab(
            "Investigate", self.build_tab,
            intro="Search a client's Rapid7 logs for an entity and review the executive summary.",
            accepts=list(ENTITY_CATEGORIES), receive=self.receive, after="query",
        )

    # ---- setup ----
    def _configure_engine_paths(self):
        e = self.engine
        e.CLIENTS_FILE = Path(self.store.path)
        e.REPORTS_DIR = Path(self.ctx.data_path("reports"))
        categories = Path(self.ctx.data_path("log_categories.json"))
        if not categories.exists():
            shutil.copyfile(Path(__file__).with_name("log_categories.json"), categories)
        e.CATEGORIES_FILE = categories

    def _auto_import_from_old_ir_agent(self):
        """First run after the switch: if Settings still points at a
        standalone IR Agent folder and no clients exist here yet, bring its
        clients (keys into Credential Manager) and search categories over."""
        folder = self.ctx.get_setting("legacy_folder", "")
        if not folder or self.store.load() or self.ctx.get_setting("legacy_import_done", False):
            return ""
        if not os.path.isfile(os.path.join(folder, "clients.json")) or not self.ctx.secrets_available():
            return ""
        try:
            n, skipped = self.store.import_from_ir_agent(folder)
            old_categories = os.path.join(folder, "log_categories.json")
            if os.path.isfile(old_categories):
                shutil.copyfile(old_categories, self.engine.CATEGORIES_FILE)
            self.ctx.set_setting("legacy_import_done", True)
            return f"Imported {n} client(s) from your IR Agent folder; API keys are now in Windows Credential Manager."
        except Exception as e:
            return f"Couldn't import clients from the IR Agent folder ({e}). Add them in Settings > IR Agent."

    # ---- the tab ----
    def build_tab(self, parent):
        ui = self.ctx.ui
        form = ttk.Frame(parent, padding=(8, 8))
        form.pack(fill=tk.X)
        form.columnconfigure(1, weight=1)

        self.notice_var = tk.StringVar(value=self.import_note)
        self.notice_label = ttk.Label(form, textvariable=self.notice_var, style="Muted.TLabel", justify="left", wraplength=700)
        self.notice_label.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 6))

        ttk.Label(form, text="Client:").grid(row=1, column=0, sticky="w", pady=4)
        self.client_var = tk.StringVar()
        self.client_combo = ttk.Combobox(form, textvariable=self.client_var, state="readonly")
        self.client_combo.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=4)

        lbl = ttk.Frame(form)
        lbl.grid(row=2, column=0, sticky="w", pady=4)
        ttk.Label(lbl, text="Entity:").pack(side=tk.LEFT)
        ui.info_icon(lbl, "An IP, email, username, hostname or file hash. Tip: right-click a value anywhere in "
                          "AlertForge and choose Send to > Investigate.").pack(side=tk.LEFT, padx=(4, 0))
        self.entity_var = tk.StringVar()
        self.entity_var.trace_add("write", lambda *a: self._auto_categories())
        ttk.Entry(form, textvariable=self.entity_var).grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=4)

        lbl = ttk.Frame(form)
        lbl.grid(row=3, column=0, sticky="w", pady=4)
        ttk.Label(lbl, text="Search:").pack(side=tk.LEFT)
        ui.info_icon(lbl, lambda: self._categories_help()).pack(side=tk.LEFT, padx=(4, 0))
        cat_row = ttk.Frame(form)
        cat_row.grid(row=3, column=1, sticky="w", padx=(8, 0), pady=4)
        self.cat_vars = {}
        self._cats_manual = False
        try:
            choices = self.engine.category_choices()
        except Exception:
            choices = [("all", "All")]
        for key, label in choices:
            var = tk.BooleanVar(value=False)
            ttk.Checkbutton(cat_row, text=label, variable=var,
                            command=lambda k=key: self._on_category_clicked(k)).pack(side=tk.LEFT, padx=(0, 12))
            self.cat_vars[key] = var

        ttk.Label(form, text="Time range:").grid(row=4, column=0, sticky="w", pady=4)
        self.range_var = tk.StringVar(value=self.ctx.get_setting("default_time_range", "7d"))
        range_row = ttk.Frame(form)
        range_row.grid(row=4, column=1, sticky="w", padx=(8, 0), pady=4)
        for val, label in TIME_RANGES:
            ttk.Radiobutton(range_row, text=label, value=val, variable=self.range_var).pack(side=tk.LEFT, padx=(0, 12))

        lbl = ttk.Frame(form)
        lbl.grid(row=5, column=0, sticky="w", pady=4)
        ttk.Label(lbl, text="Custom (UTC):").pack(side=tk.LEFT)
        ui.info_icon(lbl, "Format: YYYY-MM-DDTHH:MM (e.g. 2026-10-01T08:00). Only used when Time range is Custom.").pack(side=tk.LEFT, padx=(4, 0))
        custom_row = ttk.Frame(form)
        custom_row.grid(row=5, column=1, sticky="w", padx=(8, 0), pady=4)
        self.custom_start_var, self.custom_end_var = tk.StringVar(), tk.StringVar()
        ttk.Entry(custom_row, textvariable=self.custom_start_var, width=18).pack(side=tk.LEFT)
        ttk.Label(custom_row, text="to").pack(side=tk.LEFT, padx=8)
        ttk.Entry(custom_row, textvariable=self.custom_end_var, width=18).pack(side=tk.LEFT)

        ttk.Label(form, text="Notes:").grid(row=6, column=0, sticky="nw", pady=4)
        self.notes_text = ui.text_box(form, height=3)
        self.notes_text.grid(row=6, column=1, sticky="ew", padx=(8, 0), pady=(4, 10))

        bar = ui.wrap_toolbar(parent, padding=(8, 0))
        bar.pack(fill=tk.X)
        self.run_btn = ttk.Button(bar, text="Run Search", command=self.run_search, style="Accent.TButton")
        bar.add(self.run_btn, padx=0)
        self.cancel_btn = ttk.Button(bar, text="Cancel", command=self.cancel_search, state="disabled")
        bar.add(self.cancel_btn, padx=6)
        self.status_var = tk.StringVar(value="")
        # Own line under the buttons, wrapping to the tab's width, so a long
        # message (e.g. why a client was guessed) is never cut off.
        status = ttk.Label(parent, textvariable=self.status_var, style="Muted.TLabel", justify="left")
        status.pack(fill=tk.X, padx=8, pady=(4, 0))
        status.bind("<Configure>", lambda e: e.widget.configure(wraplength=max(200, e.width - 4)))

        self.progress_frame = ttk.Frame(parent, padding=(8, 4))
        self.progress_bar = ttk.Progressbar(self.progress_frame, mode="indeterminate", length=220)
        self.progress_bar.pack(side=tk.LEFT)
        self.elapsed_var = tk.StringVar(value="")
        ttk.Label(self.progress_frame, textvariable=self.elapsed_var, style="Muted.TLabel").pack(side=tk.LEFT, padx=(8, 0))
        self.separator = ttk.Separator(parent, orient="horizontal")
        self.separator.pack(fill=tk.X, pady=(8, 0))

        results = ttk.PanedWindow(parent, orient=tk.VERTICAL)
        results.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        top = ttk.Frame(results)
        results.add(top, weight=3)
        ui.section_header(top, "Executive Summary")
        btns = ui.wrap_toolbar(top)
        btns.pack(fill=tk.X, side=tk.BOTTOM, pady=(6, 0))
        btns.add(ttk.Button(btns, text="Copy Summary", command=self.copy_summary), padx=0)
        btns.add(ttk.Button(btns, text="Insert into Analysis", command=lambda: self.insert_summary("analysis")), padx=6)
        btns.add(ttk.Button(btns, text="Insert into Output", command=lambda: self.insert_summary("output")), padx=6)
        self.open_report_btn = ttk.Button(btns, text="Open Full Report", command=self.open_report, state="disabled")
        btns.add(self.open_report_btn, padx=6)
        self.open_client_btn = ttk.Button(btns, text="Open Client Report", command=self.open_client_report, state="disabled")
        btns.add(self.open_client_btn, padx=6)
        btns.add(ui.info_icon(btns, "Client Report: a summary of everything the account did in this period across all "
                                    "data sources - sign-ins, email, files, account changes and associated IPs/senders - i.e. what "
                                    "anyone using the account could have done. Plain language, no raw logs or log "
                                    "source names. Use your browser's Print to save it as a PDF."), padx=4)
        btns.add(ttk.Button(btns, text="Reports Folder", command=self.open_reports_folder), padx=6)
        self.summary_text = ui.text_box(top, height=8, readonly=True)
        self.summary_text.pack(fill=tk.BOTH, expand=True)
        self._set_summary("Run a search above to see its Executive Summary here.")

        bottom = ttk.Frame(results)
        results.add(bottom, weight=2)
        ui.section_header(bottom, "Entities Found",
                          info="Every IP, email, user and host seen in the matching events. Right-click one to send "
                               "it to another tab, look it up, or start a new search on it.")
        self.entity_tree = ttk.Treeview(bottom, columns=("type", "value", "events", "sources"), show="headings", height=6)
        for col, text, width in (("type", "Type", 90), ("value", "Value", 280), ("events", "Events", 70), ("sources", "Log sources", 260)):
            self.entity_tree.heading(col, text=text)
            self.entity_tree.column(col, width=width, stretch=col in ("value", "sources"))
        self.entity_tree.pack(fill=tk.BOTH, expand=True)
        self._entity_rows = {}
        ui.attach_entity_menu(self.entity_tree, lambda iid: self._entity_rows.get(iid))

        self.refresh_clients()
        self._update_notice()
        self._learn_from_old_reports()

    def _categories_help(self):
        try:
            cfg = self.engine.load_categories()
            lines = [f"{v.get('label', k)}: {', '.join(v.get('logsets', []))}" for k, v in cfg["categories"].items()]
            always = ", ".join(cfg.get("always_include", []))
        except Exception as e:
            return f"Couldn't read the search categories file: {e}"
        return ("Which Rapid7 log sets to search. Picked automatically from the entity; change it if needed.\n\n"
                + "\n".join(lines) + f"\n\nAlways searched: {always}. All searches everything.\n"
                "Edit the mapping in Settings > IR Agent.")

    def _update_notice(self):
        if not self.store.load():
            self.notice_var.set((self.import_note + "\n" if self.import_note else "")
                                + "No clients yet. Add them in Settings > IR Agent (or import from your old IR Agent folder).")
        else:
            self.notice_var.set(self.import_note)
        if self.notice_var.get():
            self.notice_label.grid()
        else:
            self.notice_label.grid_remove()

    def refresh_clients(self):
        clients = self.store.load()
        self._name_to_client = {c["name"]: c for c in clients}
        names = list(self._name_to_client)
        self.client_combo["values"] = names
        if names and self.client_var.get() not in names:
            last = self.ctx.get_setting("last_client", "")
            self.client_var.set(last if last in names else names[0])
        elif not names:
            self.client_var.set("")
        self._update_notice()

    def _set_categories(self, keys):
        for k, var in self.cat_vars.items():
            var.set(k in keys)

    def _auto_categories(self):
        if self._cats_manual:
            return
        value = self.entity_var.get().strip()
        if not value:
            return
        try:
            self._set_categories(self.engine.default_categories(self.engine.classify_entity(value)))
        except Exception:
            pass

    def _on_category_clicked(self, key):
        self._cats_manual = True
        if key == "all" and self.cat_vars["all"].get():
            self._set_categories(["all"])
        elif key != "all" and self.cat_vars[key].get() and "all" in self.cat_vars:
            self.cat_vars["all"].set(False)

    def receive(self, entity: Entity):
        """Something was sent here via right-click > Send to."""
        if self.running:
            self.status_var.set(f"A search is still running - {entity.value} was not loaded.")
            return
        self._cats_manual = False
        self.entity_var.set(entity.value)
        cats = ENTITY_CATEGORIES.get(entity.type)
        if cats:
            self._set_categories(cats)
            self._cats_manual = True   # keep the type-based choice even if the text alone would guess differently
        loaded = f"Loaded {entity.label.lower()} {entity.value}"
        if entity.source == "IR Agent":
            # Sent from this tab's own results - it belongs to the client just searched.
            self.status_var.set(f"{loaded} - same client as the last search. Check the time range, then Run Search.")
            return
        if self.ctx.get_setting("guess_client", True):
            self._apply_guess(entity.value, use_workspace=True)
        self.status_var.set(f"{loaded} - check the client and time range, then Run Search.")

    # ---- guessing the client ----
    def _learned_sets(self):
        if self._learned is None:
            self._learned = self.history.learned()
        return self._learned

    def _apply_guess(self, value, use_workspace=False):
        """Select the most likely client for `value`, if there's a clear one;
        otherwise leave the client as it is."""
        clients = self.store.load()
        if not clients or not hasattr(self, "client_var"):
            return None
        context = []
        if use_workspace:
            context = [str(v) for v in (self.ctx.get_parsed_fields() or {}).values() if v]
        client, _why = best_guess(guess_client(value, clients, self._learned_sets(), context))
        if client is not None:
            self.client_var.set(client["name"])
        return client

    def _remember_search(self, org_id, name, values, report_path=None):
        if self._history_busy:
            self._history_pending.append((org_id, name, values, report_path))
            return
        self.history.record(org_id, name, values)
        if report_path:
            scanned = set(self.history.data.get("scanned_reports", []))
            scanned.add(os.path.basename(report_path))
            self.history.data["scanned_reports"] = sorted(scanned)
        self._learned = None
        try:
            self.history.save()
        except OSError:
            pass

    def _learn_from_old_reports(self):
        """Read any reports the history hasn't seen yet (once, in the background)."""
        if self._history_busy:
            return
        folder = str(self.engine.REPORTS_DIR)
        try:
            unread = [f for f in os.listdir(folder) if f.endswith(".html") and not f.endswith("_client.html")
                      and f not in set(self.history.data.get("scanned_reports", []))]
        except OSError:
            return
        if not unread:
            return
        self._history_busy = True
        path, clients = self.history.path, self.store.load()

        def work(progress):
            hist = ClientHistory(path)
            n = hist.scan_reports(folder, clients)
            hist.save()
            return n

        def done(result, error):
            self._history_busy = False
            self.history = ClientHistory(path)
            self._learned = None
            pending, self._history_pending = self._history_pending, []
            for item in pending:
                self._remember_search(*item)

        self.ctx.run_in_background(work, done)

    # ---- running a search ----
    def _window(self):
        now = datetime.now(timezone.utc)
        rng = self.range_var.get()
        if rng == "custom":
            try:
                start = datetime.fromisoformat(self.custom_start_var.get().strip()).replace(tzinfo=timezone.utc)
                end = datetime.fromisoformat(self.custom_end_var.get().strip()).replace(tzinfo=timezone.utc)
            except ValueError:
                raise ValueError("Enter both a custom start and end as YYYY-MM-DDTHH:MM (UTC).")
            if end <= start:
                raise ValueError("The custom end must be after the start.")
            return start, end, f"{self.custom_start_var.get().strip()} to {self.custom_end_var.get().strip()}"
        days = int(rng.rstrip("d"))
        return now - timedelta(days=days), now, dict(TIME_RANGES).get(rng, rng)

    def run_search(self):
        if self.running:
            return
        entity = self.entity_var.get().strip()
        client = self._name_to_client.get(self.client_var.get())
        if not entity or not client:
            self.ctx.show_error("Missing Information", "Enter an entity and select a client.")
            return
        try:
            start, end, window_label = self._window()
        except ValueError as e:
            self.ctx.show_error("Time Range", str(e))
            return
        key = self.store.get_key(client["org_id"])
        if not key:
            self.ctx.show_error("No API Key", f"No API key is stored for {client['name']}. Re-add the client in Settings > IR Agent.")
            return
        categories = [k for k, v in self.cat_vars.items() if v.get()]
        notes = self.notes_text.get("1.0", "end-1c").strip()
        self.ctx.set_setting("last_client", client["name"])
        meta = f"{entity} ({client['name']}, {window_label})"
        self.cancel_event = threading.Event()
        cancel_event = self.cancel_event
        engine, store = self.engine, self.store

        def work(progress):
            from .rapid7_client import Rapid7Client, detect_region
            region = client.get("region")
            if not region:
                progress(f"Detecting region for {client['name']} (one-time)...")
                region = detect_region(key)
                if not region:
                    raise RuntimeError("This client's API key didn't authenticate in any Rapid7 region.")
                store.set_region(client["org_id"], region)
            r7 = Rapid7Client(api_key=key, region=region)
            info = {}
            events = engine.run_correlation(r7, entity, start, end, log=progress, categories=categories,
                                            search_info=info, cancel_event=cancel_event)
            progress(f"Building report from {len(events)} events...")
            entity_type = engine.classify_entity(entity)
            report_html = engine.build_report_html(
                {"name": client["name"], "org_id": client["org_id"]}, entity, entity_type, start, end, window_label,
                events, analyst_notes=notes, search_info=info, back_url=None)
            path = engine.save_report({"name": client["name"]}, entity, report_html)
            progress("Building client report...")
            from .client_report import build_client_report_html
            client_html = build_client_report_html(client["name"], entity, start, end, events, search_info=info)
            client_path = Path(str(path)[:-5] + "_client.html")
            client_path.write_text(client_html, encoding="utf-8")
            from parser_core import extract_ir_agent_summary, html_fragment_to_text
            summary_html = extract_ir_agent_summary(report_html)
            summary = html_fragment_to_text(summary_html) if summary_html else ""
            parsed = [ev for ev in events if not engine.is_always_included(engine.event_logset(ev))]
            buckets = engine.build_correlation_summary(parsed)
            found = []
            for bucket, etype in BUCKET_TYPES:
                for value, data in buckets.get(bucket, {}).items():
                    found.append((etype, value, data["count"], sorted(data["sources"])))
            found.sort(key=lambda r: -r[2])
            all_values = [value for _etype, value, _n, _src in found]
            return {"summary": summary, "path": str(path), "client_path": str(client_path),
                    "history": (client["org_id"], client["name"], searched_and_found(entity, all_values)),
                    "entities": found[:MAX_ENTITY_ROWS],
                    "entity_total": len(found), "events": len(events), "meta": meta}

        self._set_running(True)
        self.ctx.run_in_background(work, self._on_done, on_progress=self.status_var.set)

    def cancel_search(self):
        if self.cancel_event is not None:
            self.cancel_event.set()
            self.status_var.set("Cancelling - waiting for the batches already running to finish...")
            self.cancel_btn.config(state="disabled")

    def _set_running(self, running):
        self.running = running
        self.run_btn.config(state="disabled" if running else "normal")
        self.cancel_btn.config(state="normal" if running else "disabled")
        if running:
            self.status_var.set("Starting search...")
            self.progress_frame.pack(fill=tk.X, before=self.separator)
            self.progress_bar.start(15)
            self._started = datetime.now()
            self._tick()
        else:
            self.progress_bar.stop()
            self.progress_frame.pack_forget()

    def _tick(self):
        if not self.running:
            return
        secs = int((datetime.now() - self._started).total_seconds())
        self.elapsed_var.set(f"{secs // 60}m {secs % 60:02d}s elapsed")
        self.progress_frame.after(1000, self._tick)

    def _on_done(self, result, error):
        self._set_running(False)
        if error is not None:
            if type(error).__name__ == "SearchCancelled":
                self.status_var.set("Search cancelled.")
                return
            self.status_var.set("Search failed.")
            self.ctx.show_error("Search Failed", f"{error}\n\nIf this keeps happening, the client's API key may be "
                                "invalid or expired - re-add it in Settings > IR Agent.")
            return
        self.last_report_path = result["path"]
        self.last_client_path = result.get("client_path")
        if result.get("history"):
            self._remember_search(*result["history"], report_path=result["path"])
        self.open_report_btn.config(state="normal")
        self.open_client_btn.config(state="normal" if self.last_client_path else "disabled")
        self._set_summary(result["summary"] or "The search finished, but the report had no Executive Summary. "
                                               "Use Open Full Report to see the results.")
        self._fill_entities(result["entities"])
        more = f" (showing top {MAX_ENTITY_ROWS} of {result['entity_total']} entities)" if result["entity_total"] > MAX_ENTITY_ROWS else ""
        self.status_var.set(f"Done: {result['events']} events{more}.")
        if result["summary"]:
            self.ctx.share_with_ask_ai(result["meta"], result["summary"])

    def _fill_entities(self, rows):
        self.entity_tree.delete(*self.entity_tree.get_children())
        self._entity_rows = {}
        for i, (etype, value, count, sources) in enumerate(rows):
            iid = f"e{i}"
            self._entity_rows[iid] = Entity(etype, value, "IR Agent")
            self.entity_tree.insert("", tk.END, iid=iid, values=(EntityType.LABELS.get(etype, etype), value, count, ", ".join(sources)))

    def _set_summary(self, text):
        self.summary_text.configure(state="normal")
        self.summary_text.delete("1.0", tk.END)
        self.summary_text.insert(tk.END, text)
        self.summary_text.configure(state="disabled")

    def copy_summary(self):
        self.ctx.copy_to_clipboard(self.summary_text.get("1.0", "end-1c"))
        self.status_var.set("Summary copied.")

    def insert_summary(self, target):
        text = self.summary_text.get("1.0", "end-1c").strip()
        if not self.last_report_path or not text:
            self.status_var.set("Run a search first.")
            return
        self.ctx.insert_text(target, "IR Agent summary:\n" + text + "\n")
        self.status_var.set(f"Summary inserted into {target.title()}.")

    def open_report(self):
        if self.last_report_path and os.path.exists(self.last_report_path):
            self.ctx.open_url(Path(self.last_report_path).as_uri())

    def open_client_report(self):
        if self.last_client_path and os.path.exists(self.last_client_path):
            self.ctx.open_url(Path(self.last_client_path).as_uri())

    def open_reports_folder(self):
        folder = Path(self.engine.REPORTS_DIR)
        folder.mkdir(parents=True, exist_ok=True)
        self.ctx.open_url(folder.as_uri())

    # ---- Settings > IR Agent ----
    def build_settings(self, ctx, parent):
        ui = ctx.ui
        ttk.Label(parent, text="Clients and their Rapid7 Organization API keys. Keys are stored in Windows Credential "
                               "Manager, never in a file.", style="Muted.TLabel", wraplength=520, justify="left"
                  ).pack(anchor="w", padx=8, pady=(10, 6))
        if not ctx.secrets_available():
            ttk.Label(parent, text="Secure key storage isn't available on this system, so clients can't be added.",
                      style="Muted.TLabel", wraplength=520, justify="left").pack(anchor="w", padx=8)

        tree = ttk.Treeview(parent, columns=("name", "org", "region", "key"), show="headings", height=6)
        for col, text, width in (("name", "Client", 170), ("org", "Org ID", 210), ("region", "Region", 70), ("key", "Key", 60)):
            tree.heading(col, text=text)
            tree.column(col, width=width, stretch=col in ("name", "org"))
        tree.pack(fill=tk.X, padx=8)
        status = tk.StringVar()

        def refresh():
            tree.delete(*tree.get_children())
            for c in self.store.load():
                tree.insert("", tk.END, iid=c["org_id"], values=(
                    c["name"], c["org_id"], c.get("region") or "-", "set" if self.store.get_key(c["org_id"]) else "MISSING"))

        add = ttk.LabelFrame(parent, text="Add a client", padding=8)
        add.pack(fill=tk.X, padx=8, pady=(10, 4))
        add.columnconfigure(1, weight=1)
        name_var, key_var, org_var = tk.StringVar(), tk.StringVar(), tk.StringVar()
        for row, (label, var, show) in enumerate((("Name:", name_var, ""), ("API key:", key_var, "*"),
                                                  ("Org ID (optional):", org_var, ""))):
            ttk.Label(add, text=label).grid(row=row, column=0, sticky="w", pady=2)
            ttk.Entry(add, textvariable=var, show=show).grid(row=row, column=1, sticky="ew", padx=(8, 0), pady=2)
        ttk.Label(add, text="Leave Org ID blank to detect it (and the region) from the key - this contacts Rapid7.",
                  style="Muted.TLabel").grid(row=3, column=0, columnspan=2, sticky="w", pady=(2, 0))

        def do_add():
            name, key, org = name_var.get().strip(), key_var.get().strip(), org_var.get().strip()
            if not name or not key:
                status.set("Name and API key are required.")
                return
            if any(c["name"].lower() == name.lower() for c in self.store.load()):
                status.set(f"A client named {name!r} already exists.")
                return
            if org:
                try:
                    self.store.add(name, org, key)
                except Exception as e:
                    status.set(f"Not saved: {e}")
                    return
                name_var.set(""); key_var.set(""); org_var.set("")
                status.set(f"Added {name}. Region will be detected on its first search.")
                refresh()
                return
            status.set("Checking the key with Rapid7...")
            add_btn.config(state="disabled")

            def done(result, error):
                add_btn.config(state="normal")
                if error is not None:
                    status.set(f"Couldn't check the key: {error}")
                    return
                region, detected = result
                if not region:
                    status.set("That key didn't authenticate in any Rapid7 region. Double-check it.")
                elif not detected:
                    status.set(f"Key works (region {region}) but the Org ID couldn't be detected - paste it in and Add again.")
                else:
                    try:
                        self.store.add(name, detected, key, region)
                    except Exception as e:
                        status.set(f"Not saved: {e}")
                        return
                    name_var.set(""); key_var.set(""); org_var.set("")
                    status.set(f"Added {name} (region {region}).")
                    refresh()

            ctx.run_in_background(lambda progress: self.engine.detect_region_and_org_id(key), done)

        def do_remove():
            sel = tree.selection()
            if not sel:
                status.set("Select a client to remove.")
                return
            name = tree.item(sel[0], "values")[0]
            if ctx.ask_yes_no("Remove Client", f"Remove {name} and delete its stored API key?"):
                self.store.remove(sel[0])
                status.set(f"Removed {name}.")
                refresh()

        def do_import():
            folder = filedialog.askdirectory(title="Select the old IR Agent folder (the one with clients.json)", parent=parent)
            if not folder:
                return
            try:
                n, skipped = self.store.import_from_ir_agent(folder)
            except Exception as e:
                status.set(f"Import failed: {e}")
                return
            old = os.path.join(folder, "log_categories.json")
            note = ""
            if os.path.isfile(old) and ctx.ask_yes_no("Search Categories", "Also replace AlertForge's search "
                                                      "categories with the ones from that IR Agent folder?"):
                shutil.copyfile(old, self.engine.CATEGORIES_FILE)
                note = " Search categories copied."
            status.set(f"Imported {n} client(s)." + (f" Skipped (no key): {', '.join(skipped)}." if skipped else "") + note)
            refresh()

        add_btn = ttk.Button(add, text="Add Client", command=do_add, style="Accent.TButton")
        add_btn.grid(row=4, column=0, sticky="w", pady=(8, 0))
        row, _ = ui.button_grid(parent, [("Remove Selected", do_remove), ("Import from IR Agent Folder...", do_import),
                                          ("Edit Search Categories...", lambda: ctx.open_url(Path(self.engine.CATEGORIES_FILE).as_uri()))])
        row.pack(fill=tk.X, padx=8, pady=(6, 0))
        ttk.Label(parent, textvariable=status, style="Muted.TLabel", wraplength=520, justify="left").pack(anchor="w", padx=8, pady=(6, 8))
        refresh()

        def on_save():
            if hasattr(self, "client_combo"):
                self.refresh_clients()
            return True
        return on_save
