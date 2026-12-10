"""
AlertForge - a lightweight note-taking / triage tool for SOC analysts.

Workflow: paste raw JSON log(s) -> parse to auto-extract key fields ->
write analysis -> insert an escalation template or false-positive
response (auto-filled from the parsed fields) -> assemble final ticket
text -> copy to clipboard and paste into your ticketing system.

Run:      python app.py
Build:    pyinstaller --onefile --windowed --name AlertForge app.py
          then copy field_mappings.json next to the built exe.
          (see README.md for full instructions)
"""

import json
import os
import queue
import re
import shutil
import sys
import threading
import traceback
import time
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime
from tkinter import ttk, messagebox, filedialog, simpledialog
from tkinter import font as tkfont

from parser_core import (
    DB, FieldMapper, fill_template, CANONICAL_FIELDS, TRANSFORMS, INCIDENT_STATUSES,
    find_unresolved_tag_spans, remove_unresolved_tags, sanitize_text, SANITIZE_CATEGORIES, SANITIZE_CATEGORY_LABELS,
    TEXT_TOOL_OPERATIONS, apply_text_tools, virustotal_url,
    find_misspelled_word_spans, spelling_suggestions,
    parse_ai_sections, filled_fields_first, field_preview, guess_text_tool, split_log_entries, check_output_before_copy,
    AI_TEXT_ITEMS, normalize_template_import,
)
import ai_providers
import secrets_store
from alertforge.api import Plugin
from alertforge.builtin import BUILTIN_PLUGINS
from alertforge.entities import (Entity, EntityType, detect_entity, entities_from_field, entities_in_text,
                                 entity_from_field, text_entity)
from alertforge.queries import queries_for_entity, queries_for_entities
from alertforge.registry import PluginRegistry


APP_TITLE = "AlertForge"
APP_VERSION = "1.2"
APP_TAGLINE = "Your cybersecurity workbench."

CATEGORY_TO_LABEL = {"escalation": "ESC", "false_positive": "FP"}
LABEL_TO_CATEGORY = {v: k for k, v in CATEGORY_TO_LABEL.items()}

FONT_FAMILY = "Segoe UI"
MONO_FAMILY = "Consolas"

# Rich-text formatting tags available in the Notes tab only (Bold / Italic /
# Underline / Strikethrough / Heading toolbar). Each note's body is stored
# as {"alertforge_rich_text": 1, "runs": [{"text": ..., "styles": [...]}]}
# in the same 'body' column notes have always used - see
# _note_body_from_editor / _note_body_to_editor. Notes saved before this
# feature existed are plain text and load back in unformatted.
NOTE_STYLE_TAGS = ("bold", "italic", "bold_italic", "underline", "strike", "heading")

# Adjustable UI text size (A-/A+ in the header, or Ctrl+-/Ctrl+=/Ctrl+0).
# All ttk styles and the plain tk.Text boxes scale off this one value.
FONT_SIZE_DEFAULT = 12
FONT_SIZE_MIN = 8
FONT_SIZE_MAX = 20
FONT_SIZE_STEP = 1

# Simple light theme + a dark-blue theme, applied to both ttk styles and
# the plain tk.Text widgets (which ttk styling doesn't reach).
THEMES = {
    "light": {
        "bg": "#f3f5fa",
        "panel": "#ffffff",
        "fg": "#1b2430",
        "muted_fg": "#5b6470",
        "accent": "#2f6fed",
        "accent_active": "#1d4fc4",
        "accent_fg": "#ffffff",
        "border": "#d7dce4",
        "text_bg": "#ffffff",
        "text_fg": "#1b2430",
        "select_bg": "#dce8ff",
        "tree_bg": "#ffffff",
        "tree_alt": "#f2f5fb",
        "danger": "#c62828",
    },
    "dark": {
        "bg": "#0c1526",
        "panel": "#11213b",
        "fg": "#e7edf7",
        "muted_fg": "#93a4c2",
        "accent": "#4f8dfd",
        "accent_active": "#6fa8ff",
        "accent_fg": "#08101f",
        "border": "#23324f",
        "text_bg": "#0a1424",
        "text_fg": "#e7edf7",
        "select_bg": "#1f3a63",
        "tree_bg": "#0f1c32",
        "tree_alt": "#132540",
        "danger": "#ff6b6b",
    },
}


def base_dir():
    """Directory the app's data files live in - works both when run as a
    plain script and when frozen into a PyInstaller onefile exe."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


DB_PATH = os.path.join(base_dir(), "alertforge.db")
MAPPING_PATH = os.path.join(base_dir(), "field_mappings.json")
SETTINGS_PATH = os.path.join(base_dir(), "app_settings.json")
# Drop-in plugins (see PLUGINS.md) and each plugin's own data files.
INTEGRATIONS_DIR = os.path.join(base_dir(), "integrations")
PLUGIN_DATA_DIR = os.path.join(base_dir(), "plugin_data")

# Every built-in tab, in display order (plugin tabs are slotted in at
# startup - see _compute_tab_defs): (id, display label, the
# ttk.Frame attribute name it's built on). The id is what's persisted in
# app_settings.json and never shown to the user, so renaming a tab's
# label later won't orphan anyone's hidden-tabs choice. Workspace is
# deliberately not hideable (see TAB_DEFS usage in _build_ui /
# _build_show_hide_tabs_dialog) - it's the main triage screen, and
# always leaving at least one tab visible avoids a confusingly blank
# notebook if someone hides everything else.
TAB_DEFS = [
    ("workspace", "Workspace", "workspace_tab"),
    ("templates", "Templates", "templates_tab"),
    ("query", "Query", "query_tab"),
    ("ask_ai", "Ask AI", "ask_ai_tab"),
    ("incidents", "Incidents", "incidents_tab"),
    ("notes", "Notes", "notes_tab"),
    ("sanitize", "Sanitize", "sanitize_tab"),
    ("texttools", "Text Tools", "texttools_tab"),
    ("mapping", "Mappings", "mapping_tab"),
]
NON_HIDEABLE_TABS = {"workspace"}

# One-line purpose shown at the top of each tab (see _add_tab_intros).
TAB_INTROS = {
    "workspace": "Triage an alert: parse its logs, write your analysis, and build the ticket output.",
    "templates": "Create and edit reusable ticket templates, query templates, and AI prompts.",
    "query": "Send a user, host, IP or hash here (or type one in) to get ready-to-copy KQL and LEQL queries for it.",
    "ask_ai": "Ask an AI model about the current incident, using sanitized context you review first.",
    "incidents": "Browse, reload, and track the status of saved incidents.",
    "notes": "Keep quick-reference notes: KB articles, saved queries, and procedures.",
    "sanitize": "Redact sensitive values from logs before sharing them outside the team.",
    "texttools": "Decode, extract, clean up, and defang text and indicators.",
    "mapping": "Control how pasted JSON logs are recognized and which fields are extracted.",
}


SETTINGS_DEFAULTS = {
    "hidden_tabs": [],
    # Per-plugin settings, {plugin_id: {key: value}} - see AppBridge.
    "plugins": {},
    # Plugin ids turned off in View > Plugins (takes effect on restart).
    "disabled_plugins": [],
    # Legacy (v1.2 and earlier): where the standalone IR Agent app lived.
    # Only read once, so the built-in IR Agent plugin can import its
    # clients and search categories. Kept so that import still works.
    "ir_agent_folder": "",
    "ir_agent_url": "http://127.0.0.1:5000",
    # AI integration (Ask AI tab). ai_provider is one of "none", "anthropic",
    # "openai", "ollama" - "none" means the Ask AI tab shows a setup prompt
    # instead of a send button. The two *_api_key entries below are kept
    # BLANK in this file on purpose: the real keys live in the OS
    # credential store (see secrets_store.py) - a key only ever sits here
    # as a fallback if it couldn't be moved there, and is migrated on the
    # next launch where the store works.
    "ai_provider": "none",
    "ai_anthropic_api_key": "",
    "ai_anthropic_model": "claude-sonnet-4-5",
    "ai_openai_api_key": "",
    "ai_openai_model": "gpt-4o-mini",
    "ai_ollama_base_url": "http://localhost:11434",
    "ai_ollama_model": "llama3.1",
}


def load_app_settings():
    """Load app_settings.json (local UI preferences like which tabs are
    hidden, and the IR Agent integration's folder/URL) - separate from
    field_mappings.json (parser config, meant to be shared/edited
    deliberately) and alertforge.db (case data/content). Missing or
    corrupt file just means default settings, not an error - this is a
    convenience, nothing analysts depend on for their work."""
    if not os.path.exists(SETTINGS_PATH):
        return json.loads(json.dumps(SETTINGS_DEFAULTS))
    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return json.loads(json.dumps(SETTINGS_DEFAULTS))
    if not isinstance(data, dict):
        return json.loads(json.dumps(SETTINGS_DEFAULTS))
    settings = json.loads(json.dumps(SETTINGS_DEFAULTS))
    hidden = data.get("hidden_tabs", [])
    if isinstance(hidden, list):
        settings["hidden_tabs"] = [t for t in hidden if isinstance(t, str)]
    for key in (
        "ir_agent_folder", "ir_agent_url", "ai_provider",
        "ai_anthropic_api_key", "ai_anthropic_model",
        "ai_openai_api_key", "ai_openai_model",
        "ai_ollama_base_url", "ai_ollama_model",
    ):
        val = data.get(key, "")
        if isinstance(val, str):
            settings[key] = val
    plugins = data.get("plugins", {})
    if isinstance(plugins, dict):
        settings["plugins"] = {k: v for k, v in plugins.items() if isinstance(k, str) and isinstance(v, dict)}
    disabled = data.get("disabled_plugins", [])
    if isinstance(disabled, list):
        settings["disabled_plugins"] = [d for d in disabled if isinstance(d, str)]
    if not settings["ir_agent_url"]:
        settings["ir_agent_url"] = SETTINGS_DEFAULTS["ir_agent_url"]
    if settings["ai_provider"] not in ("none", "anthropic", "openai", "ollama"):
        settings["ai_provider"] = "none"
    return settings


def save_app_settings(settings):
    with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
        json.dump(settings, f, indent=2)


def _migrate_legacy_db_filename():
    """One-time migration: this app used to be called SOC Notes and
    stored its data in soc_notes.db. If that file is still sitting next
    to the exe/script and the new alertforge.db hasn't been created yet,
    copy it over so existing templates/incidents/notes/sanitize keywords
    aren't orphaned by the rename - the app just keeps working under its
    new name with all your existing data intact. Safe to run every
    launch: once alertforge.db exists, this is a no-op."""
    legacy_path = os.path.join(base_dir(), "soc_notes.db")
    if os.path.exists(legacy_path) and not os.path.exists(DB_PATH):
        shutil.copy2(legacy_path, DB_PATH)


_migrate_legacy_db_filename()

FIELD_LABELS = {
    "user": "User / Account",
    "domain": "Domain",
    "host": "Host / Device",
    "src_ip": "Source IP",
    "dst_ip": "Destination IP",
    "process": "Process",
    "cmdline": "Command Line",
    "parent_process": "Parent Process",
    "parent_cmdline": "Parent Command Line",
    "timestamp": "Timestamp",
    "event_id": "Event ID / Type",
    "event_type": "Event Category",
    "result": "Result",
    "location": "Location",
    "device_os": "Device OS",
}


def field_label(key):
    """Human-friendly label for a field key. Known cross-source fields use
    FIELD_LABELS; anything source-specific (geoip_city, process_sha256,
    rule_name, etc.) is auto-humanized."""
    if key in FIELD_LABELS:
        return FIELD_LABELS[key]
    label = key.replace("_", " ").strip()
    label = re.sub(r"\bgeoip\b", "GeoIP", label, flags=re.IGNORECASE)
    label = re.sub(r"\bip\b", "IP", label, flags=re.IGNORECASE)
    label = re.sub(r"\bpid\b", "PID", label, flags=re.IGNORECASE)
    label = re.sub(r"\bsha(1|256)\b", r"SHA\1", label, flags=re.IGNORECASE)
    label = re.sub(r"\bmd5\b", "MD5", label, flags=re.IGNORECASE)
    label = re.sub(r"\bos\b", "OS", label, flags=re.IGNORECASE)
    return label[:1].upper() + label[1:] if label else key


class WrapToolbar(ttk.Frame):
    """A horizontal row of widgets (buttons, labels, entries, etc.) that
    automatically wraps onto additional rows when there isn't enough
    width to show everything on one line, instead of letting the extra
    widgets run off the edge and become invisible with no way to reach
    them - the problem that shows up when the window (or a split pane
    inside it) gets narrow, e.g. side-by-side with a browser window, or
    the app is used less than full-screen.

    Add widgets with .add(widget, padx, pady) instead of packing them
    directly onto this frame; wrapping is recalculated automatically
    whenever this frame is resized.

    Implementation note: every widget is positioned directly with
    .place(x=, y=, width=, height=) on this frame itself - not pack()
    and not grid(). Two earlier implementations both had real bugs:
    - grid(row=row, column=col, ...) sizes each COLUMN to fit the widest
      widget ever placed in that column across every row, so a wide
      button landing in column 0 on one row would silently stretch
      column 0 on every other row too (visible gap after the Notes
      tab's "B" bold button).
    - A second version tried per-row pack()-based sub-Frames, with each
      widget packed into its row's frame via pack(in_=row_frame, ...).
      That widget's real Tk parent stays this WrapToolbar (not
      row_frame), which is a documented, legal Tk pattern - but in
      practice, inside a ttk.Notebook tab with this class's own
      destroy-and-rebuild-every-reflow behavior, the row frames and
      their contents would end up with correct, sane geometry
      (winfo_ismapped() even reported 1) while never actually being
      painted on screen - nothing thrown, no exception, just an empty
      strip on screen confirmed via a live Xvfb/screenshot test. Rather
      than chase that further, .place() sidesteps the whole class of
      problem: every widget's real parent, geometry manager, AND master
      are all this same frame, with no cross-widget/cross-frame
      reparenting trick involved anywhere.

    Since .place() doesn't report a size back to the parent the way
    pack/grid do, this frame's own height is set explicitly to the
    total height used by the last reflow."""

    # Every live WrapToolbar registers itself here so reflow_all() can
    # force-recompute every instance at once - needed because a toolbar
    # sitting inside a ttk.Notebook tab that hasn't been selected yet is
    # never actually mapped, so it can report winfo_width()==1 forever
    # and never receive a real <Configure> event of its own even after
    # the tab is later selected (switching tabs doesn't necessarily
    # change ITS width, just its visibility) - which used to leave it
    # permanently empty. reflow_all() is called on every tab switch (see
    # SOCNotesApp._on_tab_changed) as a belt-and-suspenders fix for that.
    _instances = []

    def __init__(self, parent, padding=0, **kwargs):
        super().__init__(parent, **kwargs)
        self._items = []
        # 'padding' used to be forwarded to ttk.Frame's own padding
        # option, which only affects children managed via pack/grid -
        # place() ignores it entirely, so it's parsed here instead and
        # applied as a manual inset on every placed widget below.
        self._pad_x, self._pad_y = self._parse_padding(padding)
        self.bind("<Configure>", self._reflow)
        WrapToolbar._instances.append(self)

    @staticmethod
    def _parse_padding(padding):
        if isinstance(padding, (tuple, list)):
            vals = list(padding)
        else:
            vals = [padding]
        vals = [int(v) for v in vals]
        if len(vals) == 1:
            return vals[0], vals[0]
        return vals[0], vals[1]

    def add(self, widget, padx=3, pady=2):
        self._items.append((widget, padx, pady))
        self.after_idle(self._reflow)
        return widget

    @staticmethod
    def _pad_lr(padx):
        if isinstance(padx, (tuple, list)):
            return padx[0], padx[1]
        return padx, padx

    @classmethod
    def reflow_all(cls):
        """Force every live WrapToolbar to recompute its layout right
        now, regardless of whether it has received its own <Configure>
        event yet. Safe to call even if some tracked instances have
        since been destroyed (e.g. a tab that was rebuilt) - those are
        skipped and pruned from the registry."""
        alive = []
        for inst in cls._instances:
            try:
                if inst.winfo_exists():
                    inst._reflow()
                    alive.append(inst)
            except tk.TclError:
                pass
        cls._instances = alive

    def _reflow(self, event=None):
        if not self._items:
            return
        width = self.winfo_width()
        if width <= 1:
            # Not mapped yet (e.g. living inside a notebook tab that
            # hasn't been selected, or called before the window has any
            # real geometry) - fall back to the toplevel window's width
            # so widgets still get laid out (just without an accurate
            # wrap point) instead of staying completely invisible. A
            # later real <Configure>, or reflow_all() on the next tab
            # switch, will redo this with the toolbar's own true width.
            width = self.winfo_toplevel().winfo_width()
            if width <= 1:
                width = 100000  # absolute fallback: one unwrapped row
        avail = max(1, width - 2 * self._pad_x)

        x = 0
        y = self._pad_y
        row_h = 0
        for widget, padx, pady in self._items:
            pad_l, pad_r = self._pad_lr(padx)
            pad_t, pad_b = self._pad_lr(pady)
            req_w = widget.winfo_reqwidth()
            req_h = widget.winfo_reqheight()
            slot_w = pad_l + req_w + pad_r
            if x > 0 and x + slot_w > avail:
                y += row_h
                x = 0
                row_h = 0
            widget.place(x=self._pad_x + x + pad_l, y=y + pad_t, width=req_w, height=req_h)
            x += slot_w
            row_h = max(row_h, pad_t + req_h + pad_b)
        total_height = y + row_h + self._pad_y
        self.configure(height=total_height)


class Tooltip:
    """Small hover popup for a widget. `text` may be a string or a
    zero-argument callable (for help that changes, e.g. per template
    type). `palette` is a callable returning the current theme dict so
    the popup always matches light/dark mode."""

    DELAY_MS = 350

    def __init__(self, widget, text, palette, wraplength=420):
        self.widget = widget
        self.text = text
        self.palette = palette
        self.wraplength = wraplength
        self._tip = None
        self._after_id = None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, event=None):
        self._cancel()
        self._after_id = self.widget.after(self.DELAY_MS, self._show)

    def _cancel(self):
        if self._after_id is not None:
            try:
                self.widget.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None

    def _show(self):
        self._after_id = None
        text = self.text() if callable(self.text) else self.text
        if not text or self._tip is not None:
            return
        p = self.palette()
        tip = tk.Toplevel(self.widget)
        tip.wm_overrideredirect(True)
        try:
            tip.attributes("-topmost", True)
        except tk.TclError:
            pass
        tk.Label(
            tip, text=text, justify="left", wraplength=self.wraplength,
            background=p["panel"], foreground=p["fg"], relief="solid", borderwidth=1,
            highlightthickness=0, padx=10, pady=8, font=(FONT_FAMILY, 10),
        ).pack()
        tip.update_idletasks()
        # Below the widget, kept on the same screen area as the app window.
        x = self.widget.winfo_rootx()
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        top = self.widget.winfo_toplevel()
        right = top.winfo_rootx() + top.winfo_width()
        w = tip.winfo_reqwidth()
        if x + w > right:
            x = max(top.winfo_rootx(), right - w)
        tip.wm_geometry(f"+{x}+{y}")
        self._tip = tip

    def _hide(self, event=None):
        self._cancel()
        if self._tip is not None:
            try:
                self._tip.destroy()
            except tk.TclError:
                pass
            self._tip = None


class UIHelpers:
    """Tkinter helpers handed to plugins (ctx.ui) so plugin tabs match the
    rest of the app's look, theming and right-click behavior."""

    def __init__(self, app):
        self._app = app

    def section_header(self, parent, title, info=None, buttons=(), pady=(0, 4)):
        return self._app._section_header(parent, title, info=info, buttons=buttons, pady=pady)

    def info_icon(self, parent, text):
        return self._app._info_icon(parent, text)

    def button_grid(self, parent, specs, columns=None):
        return self._app._button_grid(parent, specs, columns=columns)

    def wrap_toolbar(self, parent, padding=0):
        return WrapToolbar(parent, padding=padding)

    def text_box(self, parent, height=None, readonly=False, mono=False):
        """A tk.Text that follows dark mode and the A-/A+ font size."""
        family = MONO_FAMILY if mono else FONT_FAMILY
        kw = {"height": height} if height else {}
        widget = tk.Text(parent, wrap="word", font=(family, self._app.font_size), borderwidth=0, undo=not readonly, **kw)
        self._app._text_widgets.append((widget, family, 0))
        if hasattr(self._app, "theme_name") and getattr(self._app, "_theme_applied", False):
            self._app._style_text_widget(widget, family)
        if readonly:
            widget.configure(state="disabled")
        return widget

    def attach_entity_menu(self, tree, resolve):
        """Right-click on a Treeview row offers "Send to"/actions for the
        Entity that resolve(row_id) returns (None = no menu)."""
        self._app._attach_entity_menu(tree, resolve)


class AppBridge:
    """The app side of alertforge.api.PluginContext. Plugins never see
    SOCNotesApp directly - only these methods - so internals can change
    without breaking them."""

    def __init__(self, app):
        self._app = app
        self.ui = UIHelpers(app)

    # ---- current incident ----
    def get_parsed_fields(self):
        return dict(self._app.extracted)

    def get_log_profile(self):
        return self._app.last_profile_label

    def insert_text(self, target, text):
        app = self._app
        if target == "output":
            app._append_output(text)
            app.notebook.select(app.workspace_tab)
        elif target == "analysis":
            if app.analysis_text.get("1.0", tk.END).strip():
                app.analysis_text.insert(tk.END, "\n" + text)
            else:
                app.analysis_text.insert(tk.END, text)
            app.analysis_text.see(tk.END)
            app.notebook.select(app.workspace_tab)
        else:
            raise ValueError(f"Unknown target {target!r} (use 'analysis' or 'output')")

    def show_tab(self, tab_id):
        self._app._show_tab_by_id(tab_id)

    def get_raw_log(self):
        return self._app.raw_logs_text.get("1.0", tk.END).rstrip("\n")

    def send_entity(self, tab_id, entity):
        app = self._app
        if tab_id == "query":
            app._send_to_query(entity)
            return
        for spec in app.plugins.tabs_accepting(entity):
            if spec.id == tab_id:
                app._send_to_tab(spec, entity)
                return
        raise ValueError(f"Tab {tab_id!r} doesn't accept a {entity.label}")

    def list_query_templates(self, syntax=""):
        return [{"syntax": r["syntax"], "label": r["label"], "body": r["body"]}
                for r in self._app.db.list_query_templates(syntax=syntax or None)]

    def share_with_ask_ai(self, label, text):
        self._app._last_investigate_summary = (label, text)
        if hasattr(self._app, "_ask_ai_refresh_context_availability"):
            self._app._ask_ai_refresh_context_availability()

    # ---- settings / secrets / data ----
    def get_plugin_setting(self, plugin_id, key, default=None):
        return self._app.app_settings.get("plugins", {}).get(plugin_id, {}).get(key, default)

    def set_plugin_setting(self, plugin_id, key, value):
        self._app.app_settings.setdefault("plugins", {}).setdefault(plugin_id, {})[key] = value
        save_app_settings(self._app.app_settings)

    def get_secret(self, name):
        try:
            return secrets_store.get_secret(name)
        except secrets_store.SecretStoreError:
            return None

    def set_secret(self, name, value):
        secrets_store.set_secret(name, value)

    def secrets_available(self):
        return secrets_store.is_available()

    def plugin_data_path(self, plugin_id, name):
        folder = os.path.join(PLUGIN_DATA_DIR, plugin_id)
        os.makedirs(folder, exist_ok=True)
        return os.path.join(folder, name)

    # ---- background work ----
    def run_in_background(self, work, on_done, on_progress=None):
        """Worker thread talks to the UI only through a queue that the Tk
        main loop drains - Tkinter isn't safe to call from other threads."""
        app = self._app
        q = queue.Queue()

        def runner():
            try:
                result = work(lambda msg: q.put(("progress", msg)))
                q.put(("done", result, None))
            except BaseException as e:  # noqa: BLE001 - handed to on_done
                q.put(("done", None, e))

        def poll():
            try:
                while True:
                    item = q.get_nowait()
                    if item[0] == "progress":
                        if on_progress:
                            app._call_plugin_safely("progress callback", on_progress, item[1])
                    else:
                        app._call_plugin_safely("background task", on_done, item[1], item[2])
                        return
            except queue.Empty:
                pass
            app.after(100, poll)

        threading.Thread(target=runner, daemon=True).start()
        app.after(100, poll)

    # ---- small conveniences ----
    def copy_to_clipboard(self, text):
        self._app.clipboard_clear()
        self._app.clipboard_append(text)

    def open_url(self, url):
        if url.startswith("file:") and os.name == "nt":
            os.startfile(urllib.request.url2pathname(urllib.parse.urlparse(url).path))  # noqa: S606
        else:
            webbrowser.open(url)

    def show_message(self, kind, title, message):
        (messagebox.showerror if kind == "error" else messagebox.showinfo)(title, message, parent=self._app)

    def ask_yes_no(self, title, message):
        return messagebox.askyesno(title, message, parent=self._app)


class SOCNotesApp(tk.Tk):
    # Sentinel value for the Workspace tab's profile-override dropdown -
    # never a real profile id/label, so it can't collide with one.
    PROFILE_OVERRIDE_AUTO = "Auto-detect (recommended)"
    # Sentinel label for the Query Builder tab's "any profile" query
    # templates - stored as profile_id "" in the DB.
    QUERY_GENERIC_PROFILE_LABEL = "(Generic - any profile)"

    def __init__(self):
        super().__init__()
        self.title(f"{APP_TITLE} v{APP_VERSION}")
        self.geometry("1280x820")
        # Kept deliberately low (rather than the old 1000x650) so the
        # window can actually shrink down to fit a half-monitor
        # split-screen layout - this app is commonly run side-by-side
        # with a browser/ticketing system, not full-screen.
        self.minsize(640, 480)

        try:
            self.db = DB(DB_PATH)
        except Exception as e:
            messagebox.showerror("Database Error", f"Could not open database:\n{e}")
            raise

        try:
            self.mapper = FieldMapper(MAPPING_PATH)
        except Exception as e:
            messagebox.showerror(
                "Field Mapping Error",
                f"Could not load field_mappings.json:\n{e}\n\n"
                f"Log parsing will be unavailable until this is fixed.",
            )
            self.mapper = None

        self.extracted = {k: "" for k in CANONICAL_FIELDS}
        self.field_order = list(CANONICAL_FIELDS)
        self.last_profile_label = ""  # log type name from the most recent parse, for the Ask AI header
        # Workspace logs: an alert can have several, each with its own text,
        # profile choice and parse result. The one being viewed is mirrored
        # in raw_logs_text / self.extracted / self.field_order, so templates
        # and everything else read "the current log" exactly as before.
        self.ws_logs = [self._ws_blank_log()]
        self.ws_active = 0
        self.current_incident_id = None
        self.current_incident_title = None

        # ---- theming setup ----
        self._text_widgets = []
        # Prose boxes (Analysis/Output/Notes/Template) that get live
        # spell-check underlines - populated by _enable_spellcheck() as
        # each box is built in _build_ui().
        self._spellcheck_widgets = set()
        self._spellcheck_after_ids = {}
        self.theme_name = "dark"
        self.font_size = FONT_SIZE_DEFAULT
        self.app_settings = load_app_settings()
        self._migrate_api_keys_to_credential_store()
        self._last_investigate_summary = None  # (label, text) shared by a plugin for Ask AI
        self._load_plugins()
        self.option_add("*Font", (FONT_FAMILY, self.font_size))
        self.style = ttk.Style(self)
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass

        self._build_menu()
        self._build_ui()
        self._refresh_template_lists()
        self._refresh_incident_list()
        self._apply_theme("dark")
        self._theme_applied = True
        # Force the pending style/geometry recalculation to run now rather
        # than waiting for the first idle cycle after mainloop() starts -
        # on Windows, ttk styles applied before the window is ever mapped
        # can otherwise render with default OS colors until something
        # (like toggling Dark Mode) forces a redraw.
        self.update_idletasks()
        # Every WrapToolbar scheduled its own first reflow via
        # after_idle() while it was being built, but tabs other than the
        # one selected by default aren't mapped yet at that point, so
        # winfo_width() reports 1 and those toolbars end up with nothing
        # packed into them at all. Force a real reflow of everything now
        # that the window has its final geometry, then again once
        # mainloop() actually starts (belt-and-suspenders for any
        # platform/timing quirk where update_idletasks() alone doesn't
        # fully settle notebook-tab geometry).
        WrapToolbar.reflow_all()
        self.after(50, WrapToolbar.reflow_all)

        # Ctrl+=/Ctrl+-/Ctrl+0 work from anywhere in the app, not just
        # when a particular widget has focus.
        self.bind_all("<Control-equal>", lambda e: self._increase_font_size())
        self.bind_all("<Control-plus>", lambda e: self._increase_font_size())
        self.bind_all("<Control-minus>", lambda e: self._decrease_font_size())
        self.bind_all("<Control-KP_Add>", lambda e: self._increase_font_size())
        self.bind_all("<Control-KP_Subtract>", lambda e: self._decrease_font_size())
        self.bind_all("<Control-0>", lambda e: self._reset_font_size())

        # Right-click edit menu (Cut/Copy/Paste/Select All, plus
        # Undo/Redo on Text boxes and spelling suggestions on the 4
        # spell-check-enabled boxes) - bound at the widget-class level so
        # every Text and Entry widget in the app gets it automatically,
        # without touching each individual widget's creation code.
        self.bind_class("Text", "<Button-3>", self._show_edit_context_menu)
        self.bind_class("TEntry", "<Button-3>", self._show_edit_context_menu)
        self.bind_class("Entry", "<Button-3>", self._show_edit_context_menu)

    # ------------------------------------------------------------------
    # Theming
    # ------------------------------------------------------------------

    def _toggle_dark_mode(self):
        self._apply_theme("dark" if self.dark_mode_var.get() else "light")

    # ------------------------------------------------------------------
    # Shared layout helpers - used by every tab so headers, help and
    # button groups look the same everywhere.
    # ------------------------------------------------------------------

    def _palette(self):
        return THEMES[self.theme_name]

    def _info_icon(self, parent, text, style="Info.TLabel"):
        """Small accent-colored (i) that shows `text` (str or callable)
        on hover - replaces the long always-visible help paragraphs."""
        icon = ttk.Label(parent, text="ⓘ", style=style, cursor="question_arrow")
        Tooltip(icon, text, self._palette)
        return icon

    def _section_header(self, parent, title, info=None, buttons=(), pady=(0, 4)):
        """One header row: bold title, optional (i) help, then any
        buttons, all left-aligned. `buttons` is a sequence of
        (text, command) or (text, command, style). Returns the frame."""
        row = ttk.Frame(parent)
        row.pack(fill=tk.X, pady=pady)
        ttk.Label(row, text=title, style="Section.TLabel").pack(side=tk.LEFT)
        if info:
            self._info_icon(row, info).pack(side=tk.LEFT, padx=(6, 0))
        for i, spec in enumerate(buttons):
            text, cmd = spec[0], spec[1]
            kw = {"style": spec[2]} if len(spec) > 2 else {}
            ttk.Button(row, text=text, command=cmd, **kw).pack(side=tk.LEFT, padx=(12 if i == 0 else 6, 0))
        return row

    def _button_grid(self, parent, specs, columns=None):
        """Equal-width buttons in a grid (default: one row). Each spec is
        (text, command) or (text, command, style); a spec of None leaves
        an empty cell. Returns (frame, [buttons])."""
        frame = ttk.Frame(parent)
        cols = columns or len(specs)
        for c in range(cols):
            frame.columnconfigure(c, weight=1, uniform="btns")
        buttons = []
        for i, spec in enumerate(specs):
            r, c = divmod(i, cols)
            if spec is None:
                buttons.append(None)
                continue
            text, cmd = spec[0], spec[1]
            kw = {"style": spec[2]} if len(spec) > 2 else {}
            btn = ttk.Button(frame, text=text, command=cmd, **kw)
            btn.grid(row=r, column=c, sticky="ew", padx=(0 if c == 0 else 3, 0 if c == cols - 1 else 3), pady=(0 if r == 0 else 6, 0))
            buttons.append(btn)
        return frame, buttons

    def _apply_theme(self, name):
        self.theme_name = name
        p = THEMES[name]
        style = self.style
        size = self.font_size
        title_size = size + 14

        self.option_add("*Font", (FONT_FAMILY, size))
        self.configure(bg=p["bg"])

        style.configure(".", background=p["bg"], foreground=p["fg"], font=(FONT_FAMILY, size))
        style.configure("TFrame", background=p["bg"])
        style.configure("Header.TFrame", background=p["panel"])
        style.configure("TLabel", background=p["bg"], foreground=p["fg"], font=(FONT_FAMILY, size))
        style.configure("TLabelframe", background=p["bg"], foreground=p["fg"], bordercolor=p["border"])
        style.configure("TLabelframe.Label", background=p["bg"], foreground=p["fg"], font=(FONT_FAMILY, size, "bold"))

        if hasattr(self, "title_label"):
            self.title_label.configure(
                text=APP_TITLE, background=p["panel"], foreground=p["accent"],
                font=(FONT_FAMILY, title_size, "bold"),
            )
        if hasattr(self, "version_label"):
            self.version_label.configure(
                text=f"v{APP_VERSION}", background=p["panel"], foreground=p["muted_fg"],
                font=(FONT_FAMILY, size),
            )
        if hasattr(self, "subtitle_label"):
            self.subtitle_label.configure(
                text=APP_TAGLINE, background=p["panel"], foreground=p["muted_fg"],
                font=(FONT_FAMILY, size),
            )
        style.configure("Subtitle.TLabel", background=p["panel"], foreground=p["muted_fg"], font=(FONT_FAMILY, size))
        style.configure("Muted.TLabel", background=p["bg"], foreground=p["muted_fg"], font=(FONT_FAMILY, size))
        style.configure("Section.TLabel", background=p["bg"], foreground=p["fg"], font=(FONT_FAMILY, size, "bold"))
        # One-line purpose at the top of each tab (see _add_tab_intros).
        style.configure("TabIntro.TLabel", background=p["bg"], foreground=p["muted_fg"], font=(FONT_FAMILY, size, "italic"))
        # The small hover-for-help icon (see _info_icon).
        style.configure("Info.TLabel", background=p["bg"], foreground=p["accent"], font=(FONT_FAMILY, size, "bold"))
        style.configure("InfoPanel.TLabel", background=p["panel"], foreground=p["accent"], font=(FONT_FAMILY, size, "bold"))

        # Normal and Accent buttons share the same padding and border width
        # so a row mixing the two lines up at exactly the same height.
        style.configure(
            "TButton", background=p["panel"], foreground=p["fg"], font=(FONT_FAMILY, size),
            padding=(10, 5), borderwidth=1, relief="flat", bordercolor=p["border"],
        )
        style.map(
            "TButton",
            background=[("active", p["select_bg"]), ("disabled", p["panel"])],
            foreground=[("disabled", p["muted_fg"])],
        )
        style.configure(
            "Accent.TButton", background=p["accent"], foreground=p["accent_fg"],
            font=(FONT_FAMILY, size, "bold"), padding=(10, 5), borderwidth=1, relief="flat",
            bordercolor=p["accent"],
        )
        style.map("Accent.TButton", background=[("active", p["accent_active"])])
        # Small "Log 1 / Log 2 / +" switcher chips in the Workspace's
        # Paste Logs header - compact so they fit on the title line.
        chip_font = (FONT_FAMILY, max(FONT_SIZE_MIN, size - 1))
        style.configure("Chip.TButton", background=p["panel"], foreground=p["fg"], font=chip_font,
                        padding=(8, 0), borderwidth=1, relief="flat", bordercolor=p["border"])
        style.map("Chip.TButton", background=[("active", p["select_bg"])])
        style.configure("ChipOn.TButton", background=p["accent"], foreground=p["accent_fg"],
                        font=(FONT_FAMILY, max(FONT_SIZE_MIN, size - 1), "bold"),
                        padding=(8, 0), borderwidth=1, relief="flat", bordercolor=p["accent"])
        style.map("ChipOn.TButton", background=[("active", p["accent_active"])])

        # Notes-tab formatting toolbar buttons - labels hint at what each
        # one does (B is bold, I is italic, U is underlined).
        style.configure("NoteBold.TButton", font=(FONT_FAMILY, size, "bold"))
        style.configure("NoteItalic.TButton", font=(FONT_FAMILY, size, "italic"))
        style.configure("NoteUnderline.TButton", font=(FONT_FAMILY, size, "underline"))

        style.configure("TCheckbutton", background=p["bg"], foreground=p["fg"], font=(FONT_FAMILY, size))
        style.map("TCheckbutton", background=[("active", p["bg"])], foreground=[("disabled", p["muted_fg"])])
        style.configure("Toggle.TCheckbutton", background=p["panel"], foreground=p["fg"], font=(FONT_FAMILY, size))
        style.map("Toggle.TCheckbutton", background=[("active", p["panel"])])
        style.configure("TRadiobutton", background=p["bg"], foreground=p["fg"], font=(FONT_FAMILY, size))
        style.map("TRadiobutton", background=[("active", p["bg"])])

        style.configure("TEntry", fieldbackground=p["text_bg"], foreground=p["text_fg"], insertcolor=p["text_fg"], bordercolor=p["border"])
        style.configure("TCombobox", fieldbackground=p["text_bg"], foreground=p["text_fg"], background=p["panel"], bordercolor=p["border"], arrowcolor=p["fg"])
        style.map("TCombobox", fieldbackground=[("readonly", p["text_bg"])], foreground=[("readonly", p["text_fg"])])

        style.configure("TNotebook", background=p["bg"], borderwidth=0)
        # Slightly smaller than body text with modest padding, so all ten
        # tabs fit a half-screen window without ttk squeezing and
        # truncating their labels.
        style.configure(
            "TNotebook.Tab", background=p["panel"], foreground=p["fg"], padding=(10, 6),
            font=(FONT_FAMILY, max(FONT_SIZE_MIN, size - 1)),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", p["accent"])],
            foreground=[("selected", p["accent_fg"])],
        )

        style.configure("TPanedwindow", background=p["bg"])
        style.configure("TSeparator", background=p["border"])

        style.configure(
            "Treeview", background=p["tree_bg"], fieldbackground=p["tree_bg"], foreground=p["fg"],
            rowheight=max(20, size + 14), font=(FONT_FAMILY, size), borderwidth=0,
        )
        style.configure("Treeview.Heading", background=p["panel"], foreground=p["fg"], font=(FONT_FAMILY, size, "bold"), relief="flat")
        style.map(
            "Treeview.Heading", background=[("active", p["select_bg"])],
        )
        style.map(
            "Treeview",
            background=[("selected", p["select_bg"])],
            foreground=[("selected", p["fg"])],
        )

        # tk core widgets (Text) aren't reached by ttk styling. Each entry
        # in self._text_widgets is (widget, font_family, size_offset) - a
        # couple of compact preview boxes (Field Mappings test/advanced
        # panes) run one point smaller than the base size by design, so
        # they keep that relative offset as the base size changes.
        # Drop boxes that have since been destroyed (plugin tabs redraw).
        self._text_widgets = [t for t in self._text_widgets if t[0].winfo_exists()]
        for widget, family, offset in self._text_widgets:
            self._style_text_widget(widget, family, offset)

        # Spell-check squiggle - a colored underline on misspelled words,
        # applied to whichever box(es) are in _spellcheck_widgets
        # (currently just Analysis - see _enable_spellcheck). underlinefg
        # needs Tk 8.6.10+; older Tk falls back to a plain red word.
        for widget in self._spellcheck_widgets:
            try:
                widget.tag_configure("misspelled", underline=True, underlinefg=p["danger"])
            except tk.TclError:
                widget.tag_configure("misspelled", underline=True, foreground=p["danger"])

        # Notes tab: Bold/Italic/Underline/Strikethrough/Heading tags,
        # rebuilt at the current base size so they track the app-wide
        # A-/A+ font size control like everything else.
        if hasattr(self, "note_body_text"):
            self._configure_note_style_tags()

        # Ticket output box: bold+yellow highlight for unresolved
        # #tag/{field}/[field] placeholders, rebuilt at the current base
        # size so it tracks the app-wide A-/A+ font size control too.
        if hasattr(self, "output_text"):
            self._configure_output_tag_style()

        # Sanitize Logs tab: bold+green highlight over exactly the spans
        # sanitize_text() changed, rebuilt at the current base size for
        # the same reason as the two tag styles above.
        if hasattr(self, "sanitize_output_text"):
            self._configure_sanitize_tag_style()

        for tree in (
            getattr(self, "fields_tree", None),
            getattr(self, "tmpl_tree", None),
            getattr(self, "incidents_tree", None),
            getattr(self, "notes_tree", None),
            getattr(self, "sanitize_keywords_tree", None),
            getattr(self, "mapping_tree", None),
        ):
            if tree is not None:
                tree.tag_configure("evenrow", background=p["tree_bg"], foreground=p["fg"])
                tree.tag_configure("oddrow", background=p["tree_alt"], foreground=p["fg"])

        # VT overlay labels (see _sync_vt_overlays) track their own
        # color/font directly rather than through ttk styles - rebuild
        # their position/color/font here too so they follow theme/font
        # size changes exactly like every other themed widget in the app.
        if hasattr(self, "fields_tree"):
            self.after_idle(self._sync_vt_overlays)

        # Query tab cards are plain Text widgets drawn on demand - redraw
        # them in the new colors / size.
        if hasattr(self, "query_results_frame"):
            self._query_render()

        # native popups (dropdown lists, menus) - best effort, some
        # platforms render these natively and ignore a few of these
        self.option_add("*TCombobox*Listbox.background", p["text_bg"])
        self.option_add("*TCombobox*Listbox.foreground", p["text_fg"])
        self.option_add("*TCombobox*Listbox.selectBackground", p["select_bg"])
        self.option_add("*TCombobox*Listbox.selectForeground", p["fg"])
        self.option_add("*Menu.background", p["panel"])
        self.option_add("*Menu.foreground", p["fg"])
        self.option_add("*Menu.activeBackground", p["select_bg"])
        self.option_add("*Menu.activeForeground", p["fg"])

    def _style_text_widget(self, widget, family, offset=0):
        p = THEMES[self.theme_name]
        widget.configure(
            background=p["text_bg"], foreground=p["text_fg"],
            insertbackground=p["text_fg"], selectbackground=p["select_bg"],
            selectforeground=p["fg"], highlightthickness=1,
            highlightbackground=p["border"], highlightcolor=p["accent"],
            relief="flat", font=(family, max(FONT_SIZE_MIN, self.font_size + offset)),
        )

    @staticmethod
    def _zebra_tags(index):
        return ("evenrow",) if index % 2 == 0 else ("oddrow",)

    # ------------------------------------------------------------------
    # Font size (A-/A+ in the header, or Ctrl+-/Ctrl+=/Ctrl+0)
    # ------------------------------------------------------------------

    def _set_font_size(self, size):
        size = max(FONT_SIZE_MIN, min(FONT_SIZE_MAX, size))
        if size == self.font_size:
            return
        self.font_size = size
        self._apply_theme(self.theme_name)
        if hasattr(self, "font_size_var"):
            self.font_size_var.set(f"{self.font_size}pt")

    def _increase_font_size(self):
        self._set_font_size(self.font_size + FONT_SIZE_STEP)

    def _decrease_font_size(self):
        self._set_font_size(self.font_size - FONT_SIZE_STEP)

    def _reset_font_size(self):
        self._set_font_size(FONT_SIZE_DEFAULT)

    # ------------------------------------------------------------------
    # Right-click edit menu (Cut/Copy/Paste/Select All/Undo/Redo) + spell-check
    # ------------------------------------------------------------------

    def _show_edit_context_menu(self, event):
        widget = event.widget
        is_text = isinstance(widget, tk.Text)
        if not is_text and not isinstance(widget, (tk.Entry, ttk.Entry)):
            return
        try:
            disabled = str(widget.cget("state")) == "disabled"
        except tk.TclError:
            disabled = False

        # Reposition the cursor to the click point, unless the click
        # landed inside the current selection - moving it there would
        # otherwise wipe out a selection the analyst is about to Copy/Cut.
        click_in_selection = False
        try:
            if is_text and widget.tag_ranges("sel"):
                sel_start, sel_end = widget.tag_ranges("sel")
                click_index = widget.index(f"@{event.x},{event.y}")
                if widget.compare(sel_start, "<=", click_index) and widget.compare(click_index, "<", sel_end):
                    click_in_selection = True
            elif not is_text and widget.selection_present():
                click_index = widget.index(f"@{event.x}")
                if widget.index("sel.first") <= click_index < widget.index("sel.last"):
                    click_in_selection = True
        except tk.TclError:
            click_in_selection = False

        if not click_in_selection and not disabled:
            try:
                widget.focus_set()
                if is_text:
                    widget.mark_set("insert", f"@{event.x},{event.y}")
                else:
                    widget.icursor(f"@{event.x}")
            except tk.TclError:
                pass

        menu = tk.Menu(self, tearoff=0, **self._menu_palette_kwargs())

        # "Send to ..." and plugin actions for the selected value (or the
        # IP/email/hash/URL under the cursor) - see _entity_from_text_widget.
        entity = self._entity_from_text_widget(widget, event, is_text, click_in_selection)
        selection = ""
        if click_in_selection and widget is not getattr(self, "texttool_input_text", None):
            try:
                selection = widget.get("sel.first", "sel.last") if is_text else widget.selection_get()
            except tk.TclError:
                selection = ""
        if self._add_entity_menu_items(menu, entity, selection=selection):
            menu.add_separator()

        # If this box has spell-check enabled and the click landed on a
        # word flagged "misspelled", offer suggestions + "Add to
        # Dictionary" above the usual cut/copy/paste items.
        if is_text and widget in self._spellcheck_widgets:
            try:
                index = widget.index(f"@{event.x},{event.y}")
                tag_range = widget.tag_prevrange("misspelled", f"{index}+1c")
            except tk.TclError:
                tag_range = None
            if (
                tag_range
                and widget.compare(tag_range[0], "<=", index)
                and widget.compare(index, "<", tag_range[1])
            ):
                word = widget.get(*tag_range)
                suggestions = spelling_suggestions(word)
                if suggestions:
                    for s in suggestions:
                        menu.add_command(
                            label=s,
                            command=lambda w=widget, r=tag_range, s=s: self._apply_spelling_suggestion(w, r, s),
                        )
                else:
                    menu.add_command(label="No suggestions", state="disabled")
                menu.add_command(
                    label=f'Add "{word}" to Dictionary',
                    command=lambda w=word: self._add_to_dictionary(w),
                )
                menu.add_separator()

        if is_text:
            try:
                undo_supported = bool(widget.cget("undo"))
            except tk.TclError:
                undo_supported = False
            if undo_supported:
                menu.add_command(label="Undo", command=lambda: self._safe_edit_action(widget, "undo"))
                menu.add_command(label="Redo", command=lambda: self._safe_edit_action(widget, "redo"))
                menu.add_separator()

        menu.add_command(
            label="Cut", state="disabled" if disabled else "normal",
            command=lambda: widget.event_generate("<<Cut>>"),
        )
        menu.add_command(label="Copy", command=lambda: widget.event_generate("<<Copy>>"))
        menu.add_command(
            label="Paste", state="disabled" if disabled else "normal",
            command=lambda: widget.event_generate("<<Paste>>"),
        )
        menu.add_separator()
        menu.add_command(label="Select All", command=lambda: self._select_all_in_widget(widget))

        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    @staticmethod
    def _select_all_in_widget(widget):
        widget.focus_set()
        if isinstance(widget, tk.Text):
            widget.tag_add("sel", "1.0", "end-1c")
            widget.mark_set("insert", "end-1c")
        else:
            widget.selection_range(0, "end")
            widget.icursor("end")

    @staticmethod
    def _safe_edit_action(widget, action_name):
        try:
            if action_name == "undo":
                widget.edit_undo()
            else:
                widget.edit_redo()
        except tk.TclError:
            pass

    def _enable_spellcheck(self, widget):
        """Turn on live spell-check underlines for one prose Text box.

        Scoped deliberately to just the Analysis box - raw logs, JSON
        paths, Sanitize boxes, and Ticket Output/Notes/Template editor
        are all excluded (either full of legitimate non-dictionary
        tokens that would just add noise, or - per the analyst's own
        preference - simply not needed there).
        """
        self._spellcheck_widgets.add(widget)
        widget.bind("<<Modified>>", self._on_prose_text_modified, add="+")
        self.after_idle(lambda: self._run_spellcheck(widget))

    def _on_prose_text_modified(self, event=None):
        widget = event.widget
        if not widget.edit_modified():
            return
        widget.edit_modified(False)
        if widget not in self._spellcheck_widgets:
            return
        after_id = self._spellcheck_after_ids.pop(widget, None)
        if after_id is not None:
            try:
                self.after_cancel(after_id)
            except tk.TclError:
                pass
        self._spellcheck_after_ids[widget] = self.after(500, lambda: self._run_spellcheck(widget))

    def _run_spellcheck(self, widget):
        self._spellcheck_after_ids.pop(widget, None)
        if not widget.winfo_exists():
            return
        widget.tag_remove("misspelled", "1.0", "end")
        text = widget.get("1.0", "end-1c")
        if not text.strip():
            return
        known = self._custom_dictionary_words()
        for start, end, _word in find_misspelled_word_spans(text, known_words=known):
            widget.tag_add("misspelled", f"1.0+{start}c", f"1.0+{end}c")

    def _custom_dictionary_words(self):
        try:
            return [w["word"] for w in self.db.list_custom_dictionary_words()]
        except Exception:
            return []

    def _apply_spelling_suggestion(self, widget, range_, replacement):
        start, end = range_
        widget.delete(start, end)
        widget.insert(start, replacement)
        self._run_spellcheck(widget)

    def _add_to_dictionary(self, word):
        try:
            self.db.add_custom_dictionary_word(word)
        except Exception:
            pass
        for widget in self._spellcheck_widgets:
            if widget.winfo_exists():
                self._run_spellcheck(widget)

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _build_menu(self):
        menubar = tk.Menu(self)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="New Incident", command=self.new_incident)
        file_menu.add_command(label="Save Incident", command=self.save_incident)
        file_menu.add_separator()
        file_menu.add_command(label="Export Output", command=self.export_output)
        file_menu.add_separator()
        file_menu.add_command(label="Backup Database", command=self.backup_database)
        file_menu.add_command(label="Restore Database", command=self.restore_database)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.destroy)
        menubar.add_cascade(label="File", menu=file_menu)

        view_menu = tk.Menu(menubar, tearoff=0)
        view_menu.add_command(label="Increase Font Size", command=self._increase_font_size, accelerator="Ctrl+=")
        view_menu.add_command(label="Decrease Font Size", command=self._decrease_font_size, accelerator="Ctrl+-")
        view_menu.add_command(label="Reset Font Size", command=self._reset_font_size, accelerator="Ctrl+0")
        view_menu.add_separator()
        view_menu.add_command(label="Show/Hide Tabs...", command=self._open_show_hide_tabs_dialog)
        view_menu.add_command(label="Plugins...", command=self._open_plugins_dialog)
        menubar.add_cascade(label="View", menu=view_menu)

        settings_menu = tk.Menu(menubar, tearoff=0)
        settings_menu.add_command(label="Settings...", command=self._open_settings_dialog)
        menubar.add_cascade(label="Settings", menu=settings_menu)

        self.config(menu=menubar)

    # ------------------------------------------------------------------
    # Plugins (see PLUGINS.md and the alertforge/ package)
    # ------------------------------------------------------------------

    def _load_plugins(self):
        # The standalone IR Agent's folder, if it was set before the IR
        # Agent plugin existed - handed to the plugin once so it can import
        # clients and search categories.
        legacy = self.app_settings.get("ir_agent_folder", "")
        ir_settings = self.app_settings.setdefault("plugins", {}).setdefault("investigate", {})
        if legacy and "legacy_folder" not in ir_settings:
            ir_settings["legacy_folder"] = legacy
            try:
                save_app_settings(self.app_settings)
            except OSError:
                pass
        self.plugins = PluginRegistry(AppBridge(self), self.app_settings.get("disabled_plugins", []))
        self.plugins.load_builtin(BUILTIN_PLUGINS)
        self.plugins.load_folder(INTEGRATIONS_DIR)
        self._tab_intros = dict(TAB_INTROS)
        for spec in self.plugins.tabs:
            if spec.intro:
                self._tab_intros[spec.id] = spec.intro

    def _compute_tab_defs(self):
        """Built-in tabs plus plugin tabs, each placed after the tab it
        names in `after` (or before Incidents if it names none)."""
        defs = list(TAB_DEFS)
        for spec in self.plugins.tabs:
            entry = (spec.id, spec.label, f"plugin_tab_{spec.id}")
            ids = [d[0] for d in defs]
            if spec.after in ids:
                defs.insert(ids.index(spec.after) + 1, entry)
            elif "incidents" in ids:
                defs.insert(ids.index("incidents"), entry)
            else:
                defs.append(entry)
        return defs

    def _build_plugin_tabs(self):
        for spec in self.plugins.tabs:
            frame = getattr(self, f"plugin_tab_{spec.id}")
            try:
                spec.build(frame)
            except Exception:
                tb = traceback.format_exc()
                self.plugins.errors.append((f"{spec.label} tab", tb))
                for child in frame.winfo_children():
                    child.destroy()
                ttk.Label(
                    frame, text=f"This tab's plugin failed to load. Details are in View > Plugins.\n\n{tb.splitlines()[-1]}",
                    style="Muted.TLabel", justify="left", wraplength=700, padding=12,
                ).pack(anchor="w")

    def _show_tab_by_id(self, tab_id):
        for tid, label, attr in self.tab_defs:
            if tid == tab_id:
                frame = getattr(self, attr)
                if str(frame) not in self.notebook.tabs() or self.notebook.tab(frame, "state") == "hidden":
                    self.notebook.add(frame)  # un-hide for now; Show/Hide Tabs still remembers the choice
                self.notebook.select(frame)
                return

    def _call_plugin_safely(self, what, func, *args):
        try:
            return func(*args)
        except Exception:
            tb = traceback.format_exc()
            self.plugins.errors.append((what, tb))
            messagebox.showerror("Plugin Error", f"A plugin failed ({what}):\n\n{tb.splitlines()[-1]}\n\n"
                                 "Full details are in View > Plugins.", parent=self)
            return None

    # ---- "Send to" entity menus ----

    def _add_entity_menu_items(self, menu, entity, selection=""):
        """Adds a "Send to ..." / plugin-actions block for `entity` to a
        context menu. `selection` is the highlighted text (if the click
        was on a selection) - it can always go to Text Tools, even when
        it's too long or multi-line to be an entity. Returns True if
        anything was added."""
        block = entity.extra.get("entities") if entity is not None else None
        if block:
            counts = {}
            for e in block:
                counts[e.label] = counts.get(e.label, 0) + 1
            names = {"IP address": ("IP address", "IP addresses"), "Email address": ("email", "emails"),
                     "User": ("user", "users"), "Host": ("host", "hosts"), "File hash": ("hash", "hashes"),
                     "URL": ("URL", "URLs"), "Domain": ("domain", "domains"), "Text": ("other", "other")}
            summary = ", ".join(f"{n} {names.get(lab, (lab, lab))[n != 1]}" for lab, n in counts.items())
            one_per_line = "\n".join(e.value for e in block)
            menu.add_command(label=f"{len(block)} values: {summary}", state="disabled")
            if hasattr(self, "query_results_frame"):
                menu.add_command(label=f"Send all {len(block)} to Query", command=lambda b=block: self._send_all_to_query(b))
            if hasattr(self, "texttool_input_text"):
                menu.add_command(label="Send to Text Tools",
                                 command=lambda t=(selection or one_per_line): self._send_to_texttools(t, "extract_entities"))
            menu.add_command(label="Copy one per line", command=lambda t=one_per_line: (
                self.clipboard_clear(), self.clipboard_append(t)))
            return True
        tools_text = ""
        if hasattr(self, "texttool_input_text"):
            if selection.strip():
                tools_text = selection
            elif entity is not None and entity.type in (EntityType.TEXT, EntityType.URL):
                tools_text = entity.value
        if entity is None:
            if not tools_text:
                return False
            lines = tools_text.strip().count("\n") + 1
            menu.add_command(label=f"Selection: {len(tools_text.strip())} characters"
                             + (f", {lines} lines" if lines > 1 else ""), state="disabled")
            menu.add_command(label="Send to Text Tools", command=lambda t=tools_text: self._send_to_texttools(t))
            return True
        tabs = self.plugins.tabs_accepting(entity)
        actions = self.plugins.actions_for(entity)
        query_ok = hasattr(self, "query_results_frame")   # any value; text gets the keyword searches
        if not tabs and not actions and not query_ok and not tools_text:
            return False
        shown = entity.value if len(entity.value) <= 40 else entity.value[:37] + "..."
        menu.add_command(label=f"{entity.label}: {shown}", state="disabled")
        if query_ok:
            # The built-in Query tab takes every kind of value.
            menu.add_command(label="Send to Query", command=lambda e=entity: self._send_to_query(e))
        if tools_text:
            menu.add_command(label="Send to Text Tools", command=lambda t=tools_text: self._send_to_texttools(t))
        for spec in tabs:
            menu.add_command(label=f"Send to {spec.label}", command=lambda s=spec, e=entity: self._send_to_tab(s, e))
        for action in actions:
            label = self._action_label(action)
            menu.add_command(label=label,
                             command=lambda a=action, e=entity, l=label: self._call_plugin_safely(l, a.run, e))
        return True

    def _action_label(self, action):
        if callable(action.label):
            try:
                return str(action.label())
            except Exception:
                self.plugins.errors.append((f"{action.plugin_id} menu label", traceback.format_exc()))
                return action.plugin_id
        return action.label

    @staticmethod
    def _block_entity(text, entities, source):
        """One right-click target standing for several values (an IP list,
        an entity table) - see _add_entity_menu_items."""
        return Entity(EntityType.TEXT, text, source, extra={"entities": list(entities)})

    def _field_entity(self, key):
        """What a right-click on a parsed field offers: its value, or every
        value when the field holds several ('a; b; c')."""
        value = self.extracted.get(key, "")
        found = entities_from_field(key, value)
        if len(found) > 1:
            return self._block_entity(value, found, key)
        return found[0] if found else None

    def _send_all_to_query(self, entities):
        typed = list(entities)
        for ent in typed[:self.QUERY_MAX_ENTITIES]:
            self._query_add_entity(ent, render=False)
        self.query_active = self._query_key(typed[0])
        if len(self._query_group(typed[0].type)) > 1:
            self.query_active = self._query_group_key(typed[0].type)   # all of them in one query
        self._show_tab_by_id("query")
        self._query_render()
        if len(typed) > self.QUERY_MAX_ENTITIES:
            self.query_status_var.set(f"Added the first {self.QUERY_MAX_ENTITIES} of {len(typed)} values "
                                      "(the Query tab holds that many at once).")

    def _send_to_texttools(self, text, op=None):
        """Put `text` in Text Tools. If it's clearly Base64, URL-encoded,
        timestamps or an entity list, tick that operation and run it;
        otherwise leave the operations for the analyst to pick."""
        self._show_tab_by_id("texttools")
        self.texttool_input_text.delete("1.0", tk.END)
        self.texttool_input_text.insert("1.0", text)
        op = op or guess_text_tool(text)
        if op is None:
            self.texttool_status_var.set("Text added. Check operations above, then click Apply.")
            return
        for key, var in self.texttool_vars.items():
            var.set(key == op)
        self._do_text_tools()
        if op == "convert_utc":
            done = "Converted the time to Pacific, Mountain and Eastern."
        elif op == "extract_entities":
            done = "Listed the values by type."
        else:
            label = dict((k, l) for k, l, _f in TEXT_TOOL_OPERATIONS)[op].split(" (")[0]
            done = f"Looked like {label.replace(' Decode', '')} - decoded it."
        self.texttool_status_var.set(done + " Change the operations and click Apply to do something else.")

    def _send_to_query(self, entity):
        self._show_tab_by_id("query")
        self._query_receive_entity(entity)

    def _send_to_tab(self, spec, entity):
        self._show_tab_by_id(spec.id)
        self._call_plugin_safely(f"Send to {spec.label}", spec.receive, entity)

    def _menu_palette_kwargs(self):
        p = THEMES[self.theme_name]
        return dict(background=p["panel"], foreground=p["fg"], activebackground=p["select_bg"], activeforeground=p["fg"],
                    disabledforeground=p.get("muted", p["fg"]))

    def _attach_entity_menu(self, tree, resolve, extra=None):
        """Right-click on a row: "Send to ..." items for its value.
        `extra(menu, row)` may add items of its own first (returns True if
        it added any)."""
        def on_right_click(event):
            row = tree.identify_row(event.y)
            if not row:
                return
            tree.selection_set(row)
            entity = resolve(row)
            menu = tk.Menu(self, tearoff=0, **self._menu_palette_kwargs())
            added = bool(extra and extra(menu, row))
            if entity is not None:
                if added:
                    menu.add_separator()
                if self._add_entity_menu_items(menu, entity):
                    added = True
                elif added:
                    menu.delete("end")   # the separator - nothing came after it
            if not added:
                return
            try:
                menu.tk_popup(event.x_root, event.y_root)
            finally:
                menu.grab_release()
        tree.bind("<Button-3>", on_right_click, add="+")

    @staticmethod
    def _entity_from_text_widget(widget, event, is_text, use_selection):
        """Entity for the selected text, or (no selection) for the token
        under the cursor - the latter only for unambiguous indicator types
        (IP, email, hash, URL, domain), never a guessed user/host word."""
        if use_selection:
            try:
                sel = widget.get("sel.first", "sel.last") if is_text else widget.selection_get()
            except tk.TclError:
                return None
            # Several values (an entity table, a list of IPs...), a single
            # recognized indicator, or else plain text (still searchable).
            block = entities_in_text(sel)
            if len(block) >= 2:
                return Entity(EntityType.TEXT, sel, "selection", extra={"entities": block})
            return detect_entity(sel) or text_entity(sel)
        try:
            if is_text:
                index = widget.index(f"@{event.x},{event.y}")
                line = widget.get(f"{index} linestart", f"{index} lineend")
                col = int(index.split(".")[1])
            else:
                line = widget.get()
                col = widget.index(f"@{event.x}")
        except (tk.TclError, ValueError):
            return None
        boundary = set(" \t\"'`,;()[]{}<>|=")
        start = col
        while start > 0 and line[start - 1] not in boundary:
            start -= 1
        end = col
        while end < len(line) and line[end] not in boundary:
            end += 1
        entity = detect_entity(line[start:end].rstrip(".:"))
        if entity and entity.type in ("ip", "email", "hash", "url", "domain"):
            return entity
        return None

    # ---- Settings pages contributed by plugins ----

    def _build_plugin_settings_pages(self, notebook):
        pages = []
        for lp in self.plugins.plugins:
            plugin = lp.plugin
            has_extra = type(plugin).build_settings is not Plugin.build_settings
            if not plugin.settings and not has_extra:
                continue
            page = ttk.Frame(notebook)
            notebook.add(page, text=plugin.name or plugin.id)
            fields = []
            if plugin.settings:
                form = ttk.Frame(page)
                form.pack(fill=tk.X, padx=8, pady=(10, 4))
                form.columnconfigure(1, weight=1)
                for row, setting in enumerate(plugin.settings):
                    ttk.Label(form, text=setting.label + ":").grid(row=row, column=0, sticky="w", pady=3)
                    if setting.kind == "secret":
                        current = lp.ctx.get_secret(setting.key) or ""
                    else:
                        current = lp.ctx.get_setting(setting.key, setting.default)
                    if setting.kind == "bool":
                        var = tk.BooleanVar(value=bool(current))
                        ttk.Checkbutton(form, variable=var).grid(row=row, column=1, sticky="w", padx=(8, 0))
                    elif setting.kind == "choice":
                        var = tk.StringVar(value=str(current))
                        ttk.Combobox(form, textvariable=var, values=list(setting.choices), state="readonly").grid(
                            row=row, column=1, sticky="ew", padx=(8, 0))
                    else:
                        var = tk.StringVar(value="" if current is None else str(current))
                        ttk.Entry(form, textvariable=var, show="*" if setting.kind == "secret" else "").grid(
                            row=row, column=1, sticky="ew", padx=(8, 0))
                        if setting.kind in ("folder", "file"):
                            def browse(v=var, k=setting.kind):
                                path = (filedialog.askdirectory(parent=notebook) if k == "folder"
                                        else filedialog.askopenfilename(parent=notebook))
                                if path:
                                    v.set(path)
                            ttk.Button(form, text="Browse...", command=browse).grid(row=row, column=2, padx=(6, 0))
                    if setting.help:
                        self._info_icon(form, setting.help).grid(row=row, column=3, padx=(6, 0))
                    fields.append((setting, var))
            extra_save = None
            if has_extra:
                try:
                    extra_save = plugin.build_settings(lp.ctx, page)
                except Exception:
                    tb = traceback.format_exc()
                    self.plugins.errors.append((f"{plugin.name} settings", tb))
                    ttk.Label(page, text=f"This plugin's settings failed to load:\n{tb.splitlines()[-1]}",
                              style="Muted.TLabel", wraplength=520, justify="left").pack(anchor="w", padx=8, pady=8)
            pages.append((lp, fields, extra_save))
        return pages

    def _save_plugin_settings_pages(self, pages, dialog):
        for lp, fields, extra_save in pages:
            try:
                if extra_save is not None and extra_save() is False:
                    return False
                for setting, var in fields:
                    value = var.get()
                    if setting.kind == "secret":
                        lp.ctx.set_secret(setting.key, value.strip())
                    else:
                        lp.ctx.set_setting(setting.key, value.strip() if isinstance(value, str) else value)
            except Exception as e:
                messagebox.showerror("Couldn't Save Settings",
                                     f"{lp.plugin.name}: {e}\n\nNothing else was saved.", parent=dialog)
                return False
        return True

    # ---- View > Plugins ----

    def _open_plugins_dialog(self):
        dialog = tk.Toplevel(self)
        dialog.title("Plugins")
        dialog.transient(self)
        dialog.grab_set()
        p = THEMES[self.theme_name]
        dialog.configure(bg=p["bg"])
        ttk.Label(
            dialog, text="Plugins add tabs and right-click actions. Uncheck one to turn it off "
            "(takes effect the next time AlertForge starts).\nDrop-in plugins go in the integrations folder "
            "next to AlertForge - only add plugins from people you trust; they run with your permissions.",
            style="Muted.TLabel", justify="left", wraplength=560,
        ).pack(anchor="w", padx=14, pady=(14, 8))

        disabled = set(self.app_settings.get("disabled_plugins", []))
        check_vars = {}
        rows = [(lp.plugin.id, lp.plugin.name or lp.plugin.id, lp.plugin.version, lp.origin, lp.plugin.description)
                for lp in self.plugins.plugins]
        rows += [(pid, name, "", "turned off", "") for pid, name in self.plugins.skipped]
        for pid, name, version, origin, desc in rows:
            var = tk.BooleanVar(value=pid not in disabled)
            text = f"{name}" + (f" v{version}" if version else "") + f"  ({origin})"
            ttk.Checkbutton(dialog, text=text, variable=var).pack(anchor="w", padx=14, pady=(4, 0))
            if desc:
                ttk.Label(dialog, text=desc, style="Muted.TLabel", wraplength=540, justify="left").pack(anchor="w", padx=36)
            check_vars[pid] = var

        if self.plugins.errors:
            ttk.Label(dialog, text="Problems:", style="Section.TLabel").pack(anchor="w", padx=14, pady=(12, 2))
            box = tk.Text(dialog, height=8, wrap="word", font=(MONO_FAMILY, 9), borderwidth=0,
                          background=p["panel"], foreground=p["fg"])
            box.pack(fill=tk.BOTH, expand=True, padx=14)
            box.insert(tk.END, "\n\n".join(f"{where}:\n{tb.strip()}" for where, tb in self.plugins.errors))
            box.configure(state="disabled")

        def open_folder():
            os.makedirs(INTEGRATIONS_DIR, exist_ok=True)
            AppBridge(self).open_url("file:" + urllib.request.pathname2url(INTEGRATIONS_DIR))

        def do_save():
            self.app_settings["disabled_plugins"] = sorted(pid for pid, v in check_vars.items() if not v.get())
            save_app_settings(self.app_settings)
            if set(self.app_settings["disabled_plugins"]) != disabled:
                messagebox.showinfo("Restart Needed", "Restart AlertForge to apply the plugin changes.", parent=dialog)
            dialog.destroy()

        btn_row = ttk.Frame(dialog)
        btn_row.pack(fill=tk.X, padx=14, pady=(10, 14))
        ttk.Button(btn_row, text="Save", command=do_save, style="Accent.TButton").pack(side=tk.LEFT)
        ttk.Button(btn_row, text="Cancel", command=dialog.destroy).pack(side=tk.LEFT, padx=6)
        ttk.Button(btn_row, text="Open Integrations Folder", command=open_folder).pack(side=tk.RIGHT)
        self._center_dialog_over_app(dialog)

    # ---- Show/Hide Tabs ----
    # A small settings dialog (View menu) for which tabs appear in the
    # notebook at all - lets an analyst who, say, never touches Query
    # Builder or Field Mappings tuck those out of the way. Persisted to
    # app_settings.json (this app's first-ever persisted UI preference -
    # font size/dark mode currently reset every launch) so the choice
    # survives a restart.

    def _apply_hidden_tabs(self):
        """(Re)apply self.app_settings['hidden_tabs'] to the live
        notebook - called once at startup (right after every tab is
        added) and again whenever the dialog's Save button runs.
        ttk.Notebook.hide() unmaps a tab without destroying its widget,
        so re-add()-ing the same frame later brings it back exactly as
        it was, state and all - no tab ever gets rebuilt."""
        hidden = set(self.app_settings.get("hidden_tabs", []))
        for tab_id, _label, attr in self.tab_defs:
            frame = getattr(self, attr)
            if tab_id in hidden and tab_id not in NON_HIDEABLE_TABS:
                self.notebook.hide(frame)
            else:
                self.notebook.add(frame)

    def _center_dialog_over_app(self, dialog):
        """Position a Toplevel dialog centered over the main window,
        instead of leaving it to the window manager's own default
        placement - on a multi-monitor setup that default can land the
        dialog on a completely different monitor than the app itself,
        making it look like nothing happened when a menu item is
        clicked. Called once all of a dialog's widgets are built, so
        its real requested size is known."""
        dialog.update_idletasks()
        self.update_idletasks()
        main_x, main_y = self.winfo_rootx(), self.winfo_rooty()
        main_w, main_h = self.winfo_width(), self.winfo_height()
        dlg_w, dlg_h = dialog.winfo_width(), dialog.winfo_height()
        x = main_x + max(0, (main_w - dlg_w) // 2)
        y = main_y + max(0, (main_h - dlg_h) // 2)
        dialog.geometry(f"+{x}+{y}")

    def _open_show_hide_tabs_dialog(self):
        dialog = tk.Toplevel(self)
        dialog.title("Show/Hide Tabs")
        dialog.transient(self)
        dialog.grab_set()
        p = THEMES[self.theme_name]
        dialog.configure(bg=p["bg"])

        ttk.Label(
            dialog, text="Uncheck a tab to hide it from the notebook. You can always\n"
            "bring it back from this same dialog later.",
            style="Muted.TLabel", justify="left",
        ).pack(anchor="w", padx=14, pady=(14, 8))

        hidden = set(self.app_settings.get("hidden_tabs", []))
        check_vars = {}
        for tab_id, label, _attr in self.tab_defs:
            var = tk.BooleanVar(value=tab_id not in hidden)
            if tab_id in NON_HIDEABLE_TABS:
                cb = ttk.Checkbutton(dialog, text=f"{label} (always visible)", variable=var, state="disabled")
            else:
                cb = ttk.Checkbutton(dialog, text=label, variable=var)
            cb.pack(anchor="w", padx=14, pady=2)
            check_vars[tab_id] = var

        def do_save():
            checked = {tid for tid, v in check_vars.items() if v.get()}
            if not checked:
                messagebox.showwarning("At Least One Tab", "At least one tab needs to stay visible.", parent=dialog)
                return
            new_hidden = [tid for tid, _l, _a in self.tab_defs if tid not in checked and tid not in NON_HIDEABLE_TABS]
            # Keep hidden ids of plugin tabs that aren't loaded right now
            # (disabled/removed plugin), so re-enabling it restores the choice.
            known = {tid for tid, _l, _a in self.tab_defs}
            new_hidden += [tid for tid in self.app_settings.get("hidden_tabs", []) if tid not in known]
            self.app_settings["hidden_tabs"] = new_hidden
            save_app_settings(self.app_settings)
            self._apply_hidden_tabs()
            dialog.destroy()

        btn_row = ttk.Frame(dialog)
        btn_row.pack(fill=tk.X, padx=14, pady=(10, 14))
        ttk.Button(btn_row, text="Save", command=do_save, style="Accent.TButton").pack(side=tk.LEFT)
        ttk.Button(btn_row, text="Cancel", command=dialog.destroy).pack(side=tk.LEFT, padx=6)

        self._center_dialog_over_app(dialog)

    # ---- Settings ----
    # One consolidated dialog (Settings menu) for configuration that
    # isn't a per-task action: one page per plugin that has settings
    # (e.g. IR Agent), plus the AI page.

    AI_KEY_PROVIDERS = ("anthropic", "openai")

    def _get_api_key(self, provider):
        """The API key for a cloud provider: from the OS credential store,
        or - only if a key couldn't be migrated there - the plain-text
        fallback still in app_settings.json. '' if none is set."""
        name = f"ai_{provider}_api_key"
        try:
            stored = secrets_store.get_secret(name)
        except secrets_store.SecretStoreError:
            stored = None
        return stored or self.app_settings.get(name, "") or ""

    def _migrate_api_keys_to_credential_store(self):
        """One-time (per key) move of any API key still sitting in
        app_settings.json into the OS credential store, blanking it in
        the file only AFTER the store accepted it - a failure leaves the
        key where it was (so it's never lost) and warns once at startup."""
        changed = False
        failed = ""  # the reason, once a migration fails
        for provider in self.AI_KEY_PROVIDERS:
            name = f"ai_{provider}_api_key"
            plain = self.app_settings.get(name, "")
            if not plain:
                continue
            try:
                secrets_store.set_secret(name, plain)
            except secrets_store.SecretStoreError as e:
                failed = str(e)
                continue
            self.app_settings[name] = ""
            changed = True
        if changed:
            try:
                save_app_settings(self.app_settings)
            except OSError:
                pass
        if failed:
            self.after(500, lambda: messagebox.showwarning(
                "API Key Storage",
                "An API key is still stored in app_settings.json because the secure Windows "
                "credential store couldn't be used:\n\n"
                f"{failed}\n\n"
                "The key still works, but it's in plain text in that file - don't share or "
                "upload the file while it contains a key. If the message says the 'keyring' "
                "package isn't installed, run:  pip install keyring  and restart AlertForge - "
                "the key will then move automatically.",
            ))

    def _open_settings_dialog(self):
        dialog = tk.Toplevel(self)
        dialog.title("Settings")
        dialog.transient(self)
        dialog.grab_set()
        p = THEMES[self.theme_name]
        dialog.configure(bg=p["bg"])

        notebook = ttk.Notebook(dialog, padding=(6, 6))
        notebook.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        plugin_pages = self._build_plugin_settings_pages(notebook)

        # ---- AI tab ----
        ai_tab = ttk.Frame(notebook)
        notebook.add(ai_tab, text="AI")

        ttk.Label(
            ai_tab,
            text="Choose an AI provider for the Ask AI tab. Only sanitized text is ever sent (see the\n"
            "Ask AI tab's request preview before anything goes out) - but Anthropic and OpenAI are\n"
            "cloud services: choosing either one sends that sanitized text to their servers. Local\n"
            "keeps everything on this machine (requires Ollama or a compatible server already running).\n"
            "API keys are kept in the Windows credential store for your sign-in, not in the app folder.",
            style="Muted.TLabel", justify="left", wraplength=520,
        ).pack(anchor="w", padx=8, pady=(10, 4))
        if not secrets_store.is_available():
            ttk.Label(
                ai_tab,
                text="Secure key storage isn't available on this system, so Anthropic and OpenAI keys "
                "can't be saved (Local needs no key).",
                style="Muted.TLabel", justify="left", wraplength=520,
            ).pack(anchor="w", padx=8, pady=(0, 6))
        ttk.Frame(ai_tab, height=6).pack()

        ai_form = ttk.Frame(ai_tab)
        ai_form.pack(fill=tk.X, padx=8)
        ai_form.columnconfigure(0, weight=1)

        ttk.Label(ai_form, text="Provider:").grid(row=0, column=0, sticky="w")
        ai_provider_var = tk.StringVar(value=self.app_settings.get("ai_provider", "none"))
        provider_display = {"none": "None (disabled)", **ai_providers.PROVIDER_LABELS}
        provider_display_to_id = {v: k for k, v in provider_display.items()}
        provider_combo = ttk.Combobox(
            ai_form, state="readonly",
            values=[provider_display["none"], provider_display["anthropic"], provider_display["openai"], provider_display["ollama"]],
        )
        provider_combo.set(provider_display.get(ai_provider_var.get(), provider_display["none"]))
        provider_combo.grid(row=1, column=0, sticky="ew", pady=(2, 12))

        anthropic_key_var = tk.StringVar(value=self._get_api_key("anthropic"))
        anthropic_model_var = tk.StringVar(value=self.app_settings.get("ai_anthropic_model", SETTINGS_DEFAULTS["ai_anthropic_model"]))
        openai_key_var = tk.StringVar(value=self._get_api_key("openai"))
        openai_model_var = tk.StringVar(value=self.app_settings.get("ai_openai_model", SETTINGS_DEFAULTS["ai_openai_model"]))
        ollama_url_var = tk.StringVar(value=self.app_settings.get("ai_ollama_base_url", SETTINGS_DEFAULTS["ai_ollama_base_url"]))
        ollama_model_var = tk.StringVar(value=self.app_settings.get("ai_ollama_model", SETTINGS_DEFAULTS["ai_ollama_model"]))

        anthropic_frame = ttk.Frame(ai_form)
        anthropic_frame.columnconfigure(0, weight=1)
        ttk.Label(anthropic_frame, text="Anthropic API key:").grid(row=0, column=0, sticky="w")
        ttk.Entry(anthropic_frame, textvariable=anthropic_key_var, show="*").grid(row=1, column=0, sticky="ew", pady=(2, 10))
        ttk.Label(anthropic_frame, text="Model:").grid(row=2, column=0, sticky="w")
        ttk.Entry(anthropic_frame, textvariable=anthropic_model_var).grid(row=3, column=0, sticky="ew", pady=(2, 0))

        openai_frame = ttk.Frame(ai_form)
        openai_frame.columnconfigure(0, weight=1)
        ttk.Label(openai_frame, text="OpenAI API key:").grid(row=0, column=0, sticky="w")
        ttk.Entry(openai_frame, textvariable=openai_key_var, show="*").grid(row=1, column=0, sticky="ew", pady=(2, 10))
        ttk.Label(openai_frame, text="Model:").grid(row=2, column=0, sticky="w")
        ttk.Entry(openai_frame, textvariable=openai_model_var).grid(row=3, column=0, sticky="ew", pady=(2, 0))

        ollama_frame = ttk.Frame(ai_form)
        ollama_frame.columnconfigure(0, weight=1)
        ttk.Label(ollama_frame, text="Local server address:").grid(row=0, column=0, sticky="w")
        ttk.Entry(ollama_frame, textvariable=ollama_url_var).grid(row=1, column=0, sticky="ew", pady=(2, 10))
        ttk.Label(ollama_frame, text="Model:").grid(row=2, column=0, sticky="w")
        ttk.Entry(ollama_frame, textvariable=ollama_model_var).grid(row=3, column=0, sticky="ew", pady=(2, 0))

        provider_frames = {"anthropic": anthropic_frame, "openai": openai_frame, "ollama": ollama_frame}

        def on_provider_change(event=None):
            for frame in provider_frames.values():
                frame.grid_remove()
            provider_id = provider_display_to_id.get(provider_combo.get(), "none")
            if provider_id in provider_frames:
                provider_frames[provider_id].grid(row=2, column=0, sticky="ew")

        provider_combo.bind("<<ComboboxSelected>>", on_provider_change)
        on_provider_change()

        def do_save():
            # Plugin pages first: any of them can veto the save.
            if not self._save_plugin_settings_pages(plugin_pages, dialog):
                return
            # API keys go to the credential store FIRST, and a failure
            # aborts the whole save: a key that couldn't be stored securely
            # is reported as not saved, never quietly written to the
            # settings file instead.
            try:
                for provider, key_var in (("anthropic", anthropic_key_var), ("openai", openai_key_var)):
                    name = f"ai_{provider}_api_key"
                    new_key = key_var.get().strip()
                    if new_key and new_key == self.app_settings.get(name, "") and not secrets_store.is_available():
                        continue  # unchanged plain-text fallback key and no store to move it to: leave it be
                    # Clearing a key when no store exists has nothing to delete.
                    if new_key or secrets_store.is_available():
                        secrets_store.set_secret(name, new_key)
                    self.app_settings[name] = ""
            except secrets_store.SecretStoreError as e:
                messagebox.showerror(
                    "Couldn't Save API Key",
                    f"{e}\n\nYour API key was NOT saved. Other settings were not changed either.",
                    parent=dialog,
                )
                return
            self.app_settings["ai_provider"] = provider_display_to_id.get(provider_combo.get(), "none")
            self.app_settings["ai_anthropic_model"] = anthropic_model_var.get().strip() or SETTINGS_DEFAULTS["ai_anthropic_model"]
            self.app_settings["ai_openai_model"] = openai_model_var.get().strip() or SETTINGS_DEFAULTS["ai_openai_model"]
            self.app_settings["ai_ollama_base_url"] = ollama_url_var.get().strip() or SETTINGS_DEFAULTS["ai_ollama_base_url"]
            self.app_settings["ai_ollama_model"] = ollama_model_var.get().strip() or SETTINGS_DEFAULTS["ai_ollama_model"]
            save_app_settings(self.app_settings)
            if hasattr(self, "_ask_ai_refresh_provider_status"):
                self._ask_ai_refresh_provider_status()
            dialog.destroy()

        btn_row = ttk.Frame(dialog)
        btn_row.pack(fill=tk.X, padx=14, pady=(0, 14))
        ttk.Button(btn_row, text="Save", command=do_save, style="Accent.TButton").pack(side=tk.LEFT)
        ttk.Button(btn_row, text="Cancel", command=dialog.destroy).pack(side=tk.LEFT, padx=6)

        self._center_dialog_over_app(dialog)

    def backup_database(self):
        """Copy the live alertforge.db (templates, incidents, notes - not
        field_mappings.json, which has its own export/import) to a
        location the analyst chooses, as a simple point-in-time backup."""
        path = filedialog.asksaveasfilename(
            defaultextension=".db", filetypes=[("SQLite Database", "*.db")],
            initialfile="alertforge_backup.db",
        )
        if not path:
            return
        try:
            self.db.conn.commit()
            shutil.copy2(DB_PATH, path)
        except OSError as e:
            messagebox.showerror("Backup Failed", f"Could not create backup:\n{e}")
            return
        messagebox.showinfo("Backup Created", f"Database backed up to:\n{path}")

    def restore_database(self):
        """Replace the live database with a previously backed-up .db
        file. Closes the current connection before copying over
        alertforge.db so the file isn't held open, then reopens it and
        refreshes every tab that reads from the DB."""
        path = filedialog.askopenfilename(filetypes=[("SQLite Database", "*.db"), ("All files", "*.*")])
        if not path:
            return
        if not messagebox.askyesno(
            "Restore Database",
            "This will replace ALL current templates, incidents, and notes "
            "with the contents of the selected backup file. This cannot be "
            "undone.\n\nContinue?",
        ):
            return
        try:
            self.db.close()
            shutil.copy2(path, DB_PATH)
        except OSError as e:
            messagebox.showerror("Restore Failed", f"Could not restore database:\n{e}")
        finally:
            self.db = DB(DB_PATH)
        self.current_incident_id = None
        self.current_incident_title = None
        self._refresh_template_lists()
        self._refresh_incident_list()
        self._refresh_notes_list()
        messagebox.showinfo("Restored", "Database restored. The app has been refreshed with the restored data.")

    def _build_ui(self):
        header = ttk.Frame(self, padding=(16, 12), style="Header.TFrame")
        header.pack(fill=tk.X)
        # Plain tk.Label, not ttk.Label - ttk's "AppTitle.TLabel" style
        # reliably applies its font at first render, but on at least some
        # Windows/Tk builds a *later* style.configure() font change (e.g.
        # from the A-/A+ controls) doesn't visibly propagate to an
        # already-mapped ttk.Label using that style, even though every
        # other ttk-styled widget in the app (buttons, tabs, tree
        # headings) updates correctly the same way. A plain tk.Label's
        # font is set directly via .configure() in _apply_theme below
        # (the same pattern already used for the tk.Text boxes, which
        # ttk styling never reaches at all), sidestepping that quirk
        # entirely so the title reliably tracks the app-wide font size.
        self.title_label = tk.Label(header, text=APP_TITLE, borderwidth=0, highlightthickness=0)
        self.title_label.pack(side=tk.LEFT)
        # Version number, small and muted, right after the title - so
        # anyone reporting an issue (or checking whether they're on the
        # latest build after a SharePoint update) can see at a glance
        # what they're running without opening a separate About dialog.
        # Plain tk.Label for the same font-size-tracking reason as
        # title_label/subtitle_label (see comment above).
        self.version_label = tk.Label(header, text=f"v{APP_VERSION}", borderwidth=0, highlightthickness=0)
        self.version_label.pack(side=tk.LEFT, padx=(6, 0))
        # Tagline next to the title - plain tk.Label for the same reason
        # as title_label above (guaranteed to track font-size changes).
        self.subtitle_label = tk.Label(header, text=APP_TAGLINE, borderwidth=0, highlightthickness=0)
        self.subtitle_label.pack(side=tk.LEFT, padx=(10, 0))
        self.dark_mode_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            header, text="Dark Mode", variable=self.dark_mode_var,
            command=self._toggle_dark_mode, style="Toggle.TCheckbutton",
        ).pack(side=tk.RIGHT)

        font_size_frame = ttk.Frame(header, style="Header.TFrame")
        font_size_frame.pack(side=tk.RIGHT, padx=(0, 16))
        ttk.Button(font_size_frame, text="A-", width=3, command=self._decrease_font_size).pack(side=tk.LEFT)
        self.font_size_var = tk.StringVar(value=f"{self.font_size}pt")
        ttk.Label(font_size_frame, textvariable=self.font_size_var, style="Subtitle.TLabel", width=5, anchor="center").pack(side=tk.LEFT, padx=2)
        ttk.Button(font_size_frame, text="A+", width=3, command=self._increase_font_size).pack(side=tk.LEFT)

        ttk.Separator(self, orient="horizontal").pack(fill=tk.X)

        self.notebook = ttk.Notebook(self, padding=(6, 6))
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self.workspace_tab = ttk.Frame(self.notebook)
        self.templates_tab = ttk.Frame(self.notebook)
        self.query_tab = ttk.Frame(self.notebook)
        self.ask_ai_tab = ttk.Frame(self.notebook)
        self.incidents_tab = ttk.Frame(self.notebook)
        self.notes_tab = ttk.Frame(self.notebook)
        self.sanitize_tab = ttk.Frame(self.notebook)
        self.texttools_tab = ttk.Frame(self.notebook)
        self.mapping_tab = ttk.Frame(self.notebook)

        for spec in self.plugins.tabs:
            setattr(self, f"plugin_tab_{spec.id}", ttk.Frame(self.notebook))
        self.tab_defs = self._compute_tab_defs()
        for tab_id, label, attr in self.tab_defs:
            self.notebook.add(getattr(self, attr), text=label)
        self._apply_hidden_tabs()

        self._build_workspace_tab()
        self._ws_refresh_header()
        self._build_templates_tab()
        self._build_query_tab()
        self._build_ask_ai_tab()
        self._build_incidents_tab()
        self._build_notes_tab()
        self._build_sanitize_tab()
        self._build_texttools_tab()
        self._build_mapping_tab()
        self._build_plugin_tabs()
        self._add_tab_intros()

        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self._last_tab_index = self.notebook.index(self.notebook.select())

    def _add_tab_intros(self):
        """Put the tab's one-line purpose (TAB_INTROS) above everything
        else on it, with a thin divider underneath. Added after each tab is
        built and packed before its first widget, so no tab builder needs
        to know about it. The text re-wraps to the tab's width instead of
        being clipped in a narrow window."""
        for tab_id, _label, attr in self.tab_defs:
            text = self._tab_intros.get(tab_id)
            tab = getattr(self, attr)
            slaves = tab.pack_slaves()
            if not text or not slaves:
                continue
            first = slaves[0]
            intro = ttk.Label(tab, text=text, style="TabIntro.TLabel", justify="left", padding=(8, 8, 8, 6))
            intro.pack(fill=tk.X, before=first)
            ttk.Separator(tab, orient="horizontal").pack(fill=tk.X, padx=8, pady=(0, 2), before=first)
            tab.bind(
                "<Configure>",
                lambda e, lbl=intro: lbl.configure(wraplength=max(200, e.width - 24)),
                add="+",
            )

    def _on_tab_changed(self, event):
        new_index = self.notebook.index(self.notebook.select())
        if self._last_tab_index == self.notebook.index(self.notes_tab):
            # Leaving the Notes tab - autosave whatever's open in the
            # editor rather than requiring an explicit Save Note click.
            self._note_autosave()
            self._refresh_notes_list()
            if self._selected_note_id and str(self._selected_note_id) in self.notes_tree.get_children():
                self.notes_tree.selection_set(str(self._selected_note_id))
        if new_index == 0:
            self._refresh_template_combo()
        if new_index == self.notebook.index(self.ask_ai_tab):
            self._ask_ai_check_incident_changed()
            self._ask_ai_refresh_context_availability()
        self._last_tab_index = new_index
        # A tab that hasn't been selected before is only just now being
        # mapped for the first time, so any WrapToolbar living inside it
        # may have missed its own real <Configure> event entirely (it
        # would have seen winfo_width()==1 the one time it tried to
        # reflow while still unmapped). Force every toolbar to recompute
        # now that this tab's real geometry exists.
        self.after_idle(WrapToolbar.reflow_all)

    # ---- Incident Workspace tab ----

    def _build_workspace_tab(self):
        top = WrapToolbar(self.workspace_tab, padding=(8, 8))
        top.pack(fill=tk.X)

        top.add(ttk.Button(top, text="New Incident", command=self.new_incident, style="Accent.TButton"), padx=0)
        top.add(ttk.Button(top, text="Save Incident", command=self.save_incident, style="Accent.TButton"), padx=6)
        top.add(ttk.Button(top, text="Clear All", command=self.clear_all), padx=6)
        self.incident_status_var = tk.StringVar(value="Unsaved incident")
        top.add(ttk.Label(top, textvariable=self.incident_status_var, style="Muted.TLabel"), padx=10)

        paned = ttk.PanedWindow(self.workspace_tab, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        # ---- left: raw logs + extracted fields ----
        left = ttk.Frame(paned)
        paned.add(left, weight=1)

        logs_header = self._section_header(
            left, "Paste Logs",
            info="Paste a JSON alert/log event, then click Parse Logs. The log type is detected "
            "automatically; pick a Profile only if auto-detect chooses the wrong one. For an alert "
            "with more than one log, click + Log to give each its own tab (or paste them all and "
            "Parse Logs offers to split them). Templates fill from the log you're viewing.",
        )
        self.ws_chips_frame = ttk.Frame(logs_header)
        self.ws_chips_frame.pack(side=tk.LEFT, padx=(12, 0))
        self.raw_logs_text = tk.Text(left, height=14, wrap="none", undo=True, font=(MONO_FAMILY, 10), borderwidth=0)
        self.raw_logs_text.pack(fill=tk.BOTH, expand=True, pady=(0, 6))
        self._text_widgets.append((self.raw_logs_text, MONO_FAMILY, 0))

        # Grid (not a wrapping toolbar) so it stays aligned at any width:
        # [Parse Logs][Clear Logs] / Profile: [combo....] / status
        btn_row = ttk.Frame(left)
        btn_row.pack(fill=tk.X, pady=(0, 6))
        btn_row.columnconfigure(1, weight=1)
        parse_btns, _ = self._button_grid(btn_row, [
            ("Parse Logs", self.parse_logs, "Accent.TButton"),
            ("Clear Logs", lambda: self.raw_logs_text.delete("1.0", tk.END)),
        ])
        parse_btns.grid(row=0, column=0, columnspan=2, sticky="ew")
        ttk.Label(btn_row, text="Profile:").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.profile_override_var = tk.StringVar(value=self.PROFILE_OVERRIDE_AUTO)
        # Readonly so an analyst can only ever pick from real, currently-
        # loaded profiles (kept in sync by _refresh_mapping_tree, the same
        # place the Field Mappings tab's own profile list is refreshed) -
        # never a stale/free-typed profile name. Defaults to Auto-detect,
        # the normal behavior; only needs to be touched when auto-detect
        # picks the wrong profile for a log (two profiles sharing generic
        # field names, a brand new log type, etc.).
        self.profile_override_combo = ttk.Combobox(
            btn_row, textvariable=self.profile_override_var, state="readonly", width=12
        )
        self.profile_override_combo["values"] = [self.PROFILE_OVERRIDE_AUTO]
        self.profile_override_combo.grid(row=1, column=1, sticky="ew", padx=(6, 0), pady=(6, 0))
        self.parse_status_var = tk.StringVar(value="No logs parsed yet.")
        ttk.Label(btn_row, textvariable=self.parse_status_var, style="Muted.TLabel").grid(
            row=2, column=0, columnspan=2, sticky="w", pady=(4, 0),
        )

        fields_header = self._section_header(
            left, "Extracted Fields",
            info="Click a value to copy it. Right-click a row > View full value to read a long value (scripts, command lines). "
                 "Click VT next to an IP or hash to look it up on VirusTotal.",
            pady=(4, 4),
        )
        self.ws_fields_title = fields_header.winfo_children()[0]
        columns = ("field", "value", "vt")
        self.fields_tree = ttk.Treeview(left, columns=columns, show="headings", height=10)
        self.fields_tree.heading("field", text="Field")
        self.fields_tree.heading("value", text="Value")
        self.fields_tree.heading("vt", text="")
        self.fields_tree.column("field", width=150, anchor="w")
        self.fields_tree.column("value", width=320, anchor="w")
        # Narrow and non-stretching - just wide enough for the "VT" link
        # text, never eats space from the Value column as the pane resizes.
        self.fields_tree.column("vt", width=48, anchor="center", stretch=False)
        self.fields_tree.pack(fill=tk.BOTH, expand=True, pady=(2, 0))
        # Clicking a row's Value cell copies just that value to the
        # clipboard - a quick way to grab one IP/hash/hostname without
        # selecting the text by hand. Clicking a row's VT cell (only
        # populated when the value is - in its entirety - an IP or a
        # file hash) opens a VirusTotal lookup for that value in the
        # default browser. Row selection still happens too (this doesn't
        # replace the Treeview's own click handling).
        self.fields_tree.bind("<Button-1>", self._on_fields_tree_click)
        self._attach_entity_menu(self.fields_tree, self._field_entity, extra=self._field_menu_extra)

        # ttk.Treeview can only style a whole ROW (via tags), never one
        # cell differently from the rest of that same row - so to make
        # just the "VT" cell look like a real hyperlink (accent color,
        # underlined, hand cursor) while leaving Field/Value alone, a
        # small pool of real tk.Label widgets is placed exactly on top of
        # each VT-eligible cell's pixel position via .place(), reused and
        # repositioned every time the tree's content, scroll position, or
        # selection changes (see _sync_vt_overlays). This is the standard
        # workaround for "styled/interactive content in one Treeview
        # cell" - ttk has no native support for it.
        self._vt_overlay_labels = []
        self._vt_tooltip = None
        for seq in (
            "<Configure>", "<MouseWheel>", "<Button-4>", "<Button-5>",
            "<KeyPress-Up>", "<KeyPress-Down>", "<KeyPress-Prior>", "<KeyPress-Next>",
            "<KeyPress-Home>", "<KeyPress-End>", "<<TreeviewSelect>>",
        ):
            self.fields_tree.bind(seq, lambda e: self.after_idle(self._sync_vt_overlays))
        self._populate_fields_tree()

        # ---- right: analysis + templates + output ----
        right = ttk.Frame(paned)
        paned.add(right, weight=1)

        self._section_header(right, "Analysis", buttons=(
            ("Copy", self.copy_analysis),
            ("Clear", lambda: self.analysis_text.delete("1.0", tk.END)),
        ))
        self.analysis_text = tk.Text(right, height=8, wrap="word", undo=True, font=(FONT_FAMILY, 10), borderwidth=0)
        self.analysis_text.pack(fill=tk.BOTH, expand=False, pady=(0, 8))
        self._text_widgets.append((self.analysis_text, FONT_FAMILY, 0))
        self._enable_spellcheck(self.analysis_text)
        # Live-highlights unresolved #tag/{field}/[field] placeholders
        # typed directly into Analysis, same as the Ticket Output box -
        # bound add="+" alongside the spell-check handler above, which
        # owns checking/resetting the widget's <<Modified>> flag (see
        # _on_analysis_text_modified's docstring for why this one doesn't
        # repeat that check).
        self.analysis_text.bind("<<Modified>>", self._on_analysis_text_modified, add="+")

        # Grouped into a framed section with a real grid, so the controls
        # line up in tidy columns instead of wrapping into ragged rows when
        # the window is narrow (the old WrapToolbar rows each wrapped on
        # their own and left every row starting at a different indent).
        build = ttk.LabelFrame(right, text="Ticket Output Tools", padding=(8, 6))
        build.pack(fill=tk.X, pady=(0, 8))
        build.columnconfigure(1, weight=1)

        ttk.Label(build, text="Template:").grid(row=0, column=0, sticky="w")
        self.template_combo_var = tk.StringVar()
        # Stretches with the pane (sticky "ew"); width is just the minimum.
        # The closed-state field can still be narrower than the longest
        # template name, so the dropdown POPUP list widens to fit the
        # longest name every time it opens - see _widen_template_combo_popdown.
        self.template_combo = ttk.Combobox(build, textvariable=self.template_combo_var, state="readonly", width=12)
        self.template_combo.configure(postcommand=self._widen_template_combo_popdown)
        self.template_combo.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        ttk.Button(
            build, text="Insert Filled Template", command=self.insert_filled_template, style="Accent.TButton",
        ).grid(row=1, column=0, columnspan=2, sticky="ew", pady=(6, 8))

        insert_row = ttk.Frame(build)
        insert_row.grid(row=2, column=0, columnspan=2, sticky="ew")
        for col, (text, cmd) in enumerate((
            ("Analysis", self.insert_analysis),
            ("Field Summary", self.insert_field_summary),
            ("Raw Log", self.insert_raw_log),
        )):
            insert_row.columnconfigure(col, weight=1, uniform="insert_btns")
            ttk.Button(insert_row, text=text, command=cmd).grid(
                row=0, column=col, sticky="ew", padx=(0 if col == 0 else 3, 0 if col == 2 else 3),
            )

        # The output box's own actions live in the same framed section, in
        # an even 2x2 grid, so every button for building and tidying the
        # ticket output is in one place.
        out_btns = ttk.Frame(build)
        out_btns.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        for col in (0, 1):
            out_btns.columnconfigure(col, weight=1, uniform="out_btns")
        ttk.Button(
            out_btns, text="Copy Output", command=self.copy_output, style="Accent.TButton",
        ).grid(row=0, column=0, sticky="ew", padx=(0, 3), pady=(0, 4))
        ttk.Button(
            out_btns, text="Clear Output", command=lambda: self.output_text.delete("1.0", tk.END),
        ).grid(row=0, column=1, sticky="ew", padx=(3, 0), pady=(0, 4))
        ttk.Button(
            out_btns, text="Resolve #Tags", command=self.resolve_tags_in_output,
        ).grid(row=1, column=0, sticky="ew", padx=(0, 3))
        ttk.Button(
            out_btns, text="Remove Unresolved", command=self.remove_unresolved_tags_in_output,
        ).grid(row=1, column=1, sticky="ew", padx=(3, 0))

        self._section_header(
            right, "Ticket Output",
            info="Unresolved #tag / {field} placeholders are highlighted in yellow. "
            "Use Resolve #Tags to fill them from the parsed fields, or Remove Unresolved Tags to drop the rest.",
        )
        self.output_text = tk.Text(right, height=10, wrap="word", undo=True, font=(FONT_FAMILY, 10), borderwidth=0)
        self.output_text.pack(fill=tk.BOTH, expand=True, pady=(0, 4))
        self._text_widgets.append((self.output_text, FONT_FAMILY, 0))
        # Live-highlights unresolved #tag/{field}/[field] placeholders in
        # bold yellow - <<Modified>> fires on typing, pasting (any
        # method), Undo/Redo, and every programmatic insert/delete this
        # app does to the box, so one binding covers all of those.
        self.output_text.bind("<<Modified>>", self._on_output_modified)

        self._refresh_template_combo()

    def _populate_fields_tree(self):
        for row in self.fields_tree.get_children():
            self.fields_tree.delete(row)
        # Fields that parsed with a value come first, empty ones below -
        # display order only; self.field_order (used by Insert Field
        # Summary etc.) is unchanged.
        for i, key in enumerate(filled_fields_first(self.field_order, self.extracted)):
            value = self.extracted.get(key, "")
            # Plain "VT" text as a fallback in the real Treeview cell -
            # this is what's visible for a split second before the
            # colored/underlined overlay label (see _sync_vt_overlays)
            # gets positioned on top of it, and stays visible if that
            # overlay is ever late/absent for some reason, so the row
            # never goes silently blank. No arrow glyph here on purpose:
            # not every font on every Windows install has one, and it
            # rendered as a broken/missing glyph rather than degrading
            # gracefully - the color+underline+hand-cursor of the overlay
            # communicates "clickable" reliably instead.
            vt_text = "VT" if virustotal_url(value) else ""
            # Long / multi-line values (a script block, a payload) show as
            # one short line here; right-click > View full value for the full text.
            self.fields_tree.insert(
                "", tk.END, iid=key, values=(field_label(key), field_preview(value), vt_text),
                tags=self._zebra_tags(i),
            )
        self.after_idle(self._sync_vt_overlays)

    def _vt_overlay_pool(self, count):
        """Returns a list of at least `count` reusable tk.Label overlay
        widgets (creating new ones as needed, never destroying old ones -
        they're just hidden with place_forget() and reused next time)."""
        while len(self._vt_overlay_labels) < count:
            lbl = tk.Label(self.fields_tree, text="VT", borderwidth=0, highlightthickness=0, cursor="hand2")
            lbl.bind("<Button-1>", self._on_vt_overlay_click)
            lbl.bind("<Enter>", self._on_vt_overlay_enter)
            lbl.bind("<Leave>", self._on_vt_overlay_leave)
            self._vt_overlay_labels.append(lbl)
        return self._vt_overlay_labels

    def _sync_vt_overlays(self):
        """Repositions (or hides) every VT overlay label so each one sits
        exactly on top of a currently-VISIBLE, VT-eligible row's 'vt'
        cell - called after the Extracted Fields table is rebuilt, and on
        every event that could change which rows are visible or selected
        (resize, scroll, keyboard navigation, selection change - see the
        bindings in _build_workspace_tab). A Treeview has no single
        "scrolled" event, so this over-subscribes to plausible triggers
        rather than risk a stale/misplaced overlay."""
        if not hasattr(self, "fields_tree") or not self.fields_tree.winfo_exists():
            return
        p = THEMES[self.theme_name]
        selected = set(self.fields_tree.selection())
        eligible = []
        for i, key in enumerate(self.field_order):
            if virustotal_url(self.extracted.get(key, "")):
                bbox = self.fields_tree.bbox(key, column="vt")
                if bbox:
                    eligible.append((key, bbox, i))
        labels = self._vt_overlay_pool(len(eligible))
        for idx, lbl in enumerate(labels):
            if idx >= len(eligible):
                lbl.place_forget()
                lbl._vt_key = None
                continue
            key, (x, y, w, h), row_idx = eligible[idx]
            bg = p["select_bg"] if key in selected else (p["tree_bg"] if row_idx % 2 == 0 else p["tree_alt"])
            lbl.configure(text="VT", background=bg, foreground=p["accent"], font=(FONT_FAMILY, self.font_size, "underline"))
            lbl._vt_key = key
            lbl.place(x=x, y=y, width=w, height=h)
        self._hide_vt_tooltip()

    def _open_vt_link(self, key):
        """Opens a VirusTotal lookup for field `key`'s current value in
        the default browser, or reports why it can't (blank, or not a
        recognized IP/hash) in the status line."""
        value = self.extracted.get(key, "")
        url = virustotal_url(value)
        if not url:
            self.parse_status_var.set(
                f"{field_label(key)} isn't a plain IP address or file hash - no VirusTotal lookup available."
            )
            return
        webbrowser.open(url)
        self.parse_status_var.set(f"Opened VirusTotal lookup for {value} in your browser.")

    def _on_vt_overlay_click(self, event):
        key = getattr(event.widget, "_vt_key", None)
        if key:
            self._open_vt_link(key)

    def _on_vt_overlay_enter(self, event):
        key = getattr(event.widget, "_vt_key", None)
        if not key:
            return
        url = virustotal_url(self.extracted.get(key, ""))
        if url:
            self._show_vt_tooltip(event.widget, url)

    def _on_vt_overlay_leave(self, event):
        self._hide_vt_tooltip()

    def _show_vt_tooltip(self, widget, text):
        """A small borderless popup showing the exact URL a VT link
        points to, positioned just below the hovered cell - so an
        analyst can see where they're about to be sent before clicking,
        the same way a browser's status bar previews a link target."""
        self._hide_vt_tooltip()
        p = THEMES[self.theme_name]
        tip = tk.Toplevel(self)
        tip.overrideredirect(True)
        tip.attributes("-topmost", True)
        x = widget.winfo_rootx()
        y = widget.winfo_rooty() + widget.winfo_height() + 2
        tip.geometry(f"+{x}+{y}")
        tk.Label(
            tip, text=text, background=p["panel"], foreground=p["fg"],
            font=(FONT_FAMILY, max(FONT_SIZE_MIN, self.font_size - 1)),
            borderwidth=1, relief="solid", padx=6, pady=3,
        ).pack()
        self._vt_tooltip = tip

    def _hide_vt_tooltip(self):
        tip = getattr(self, "_vt_tooltip", None)
        if tip is not None:
            try:
                tip.destroy()
            except tk.TclError:
                pass
            self._vt_tooltip = None

    def _on_fields_tree_click(self, event):
        """Clicking the 'Value' column of the Extracted Fields table
        copies just that field's value to the clipboard - handy for
        grabbing a single IP/hash/hostname to paste elsewhere without
        selecting the text by hand. The 'VT' column's own click handling
        normally happens on the overlay label sitting on top of it (see
        _on_vt_overlay_click) - the '#3' case here is just a fallback for
        the rare moment an eligible row's overlay hasn't been positioned
        yet. Clicking the 'Field' column, a heading, or empty space does
        nothing extra; the Treeview's own row-selection behavior still
        happens either way."""
        if self.fields_tree.identify_region(event.x, event.y) != "cell":
            return
        col = self.fields_tree.identify_column(event.x)
        key = self.fields_tree.identify_row(event.y)
        if not key:
            return
        if col == "#3":
            self._open_vt_link(key)
            return
        if col != "#2":
            return
        value = self.extracted.get(key, "")
        if not value:
            self.parse_status_var.set(f"{field_label(key)} is blank - nothing to copy.")
            return
        self.clipboard_clear()
        self.clipboard_append(value)
        shown = value if len(value) <= 60 else value[:57] + "..."
        self.parse_status_var.set(f"Copied {field_label(key)} to clipboard: {shown}")

    def _field_menu_extra(self, menu, key):
        value = self.extracted.get(key, "")
        if not value:
            return False
        menu.add_command(label="View full value",
                         command=lambda: self._open_value_viewer(field_label(key), self.extracted.get(key, "")))
        return True

    def _open_value_viewer(self, title, value):
        """A window showing one field's whole value - a PowerShell script
        block, a long command line, a payload - with its line breaks and
        indentation kept. Select part of it and right-click to send it to
        Text Tools, search it, etc. (the usual text menu)."""
        text = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
        p = THEMES[self.theme_name]
        win = tk.Toplevel(self)
        win.title(f"{title} - AlertForge")
        win.configure(bg=p["bg"])
        win.transient(self)
        lines = text.count("\n") + 1
        ttk.Label(win, text=f"{title}  -  {lines} line{'s' if lines != 1 else ''}, {len(text):,} characters. "
                  "Select part of it and right-click for Text Tools / search.",
                  style="Muted.TLabel", wraplength=600, justify="left").pack(anchor="w", padx=12, pady=(10, 4))
        # Buttons are packed (at the bottom) before the text, so a big
        # value can never push them out of the window.
        row = ttk.Frame(win)
        row.pack(side=tk.BOTTOM, fill=tk.X, padx=12, pady=(8, 12))
        frame = ttk.Frame(win)
        frame.pack(fill=tk.BOTH, expand=True, padx=12)
        font = tkfont.Font(family=MONO_FAMILY, size=self.font_size)
        box = tk.Text(frame, wrap="none", font=font, borderwidth=0,
                      background=p["panel"], foreground=p["fg"], insertbackground=p["fg"],
                      selectbackground=p["select_bg"], selectforeground=p["fg"], undo=False,
                      tabs=(font.measure("    "),), tabstyle="wordprocessor")
        ysb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=box.yview)
        xsb = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=box.xview)
        box.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        box.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        box.insert("1.0", text)
        # Read-only, but text can still be selected, copied and right-clicked.
        box.bind("<Key>", lambda e: None if (e.state & 0x4 or e.keysym in (
            "Left", "Right", "Up", "Down", "Prior", "Next", "Home", "End")) else "break")
        for seq in ("<<Paste>>", "<<Cut>>", "<<Clear>>"):
            box.bind(seq, lambda e: "break")

        wrap_var = tk.BooleanVar(value=False)

        def toggle_wrap():
            box.configure(wrap="word" if wrap_var.get() else "none")
            if wrap_var.get():
                xsb.grid_remove()
            else:
                xsb.grid()

        def copy_all():
            self.clipboard_clear()
            self.clipboard_append(text)
            status.set("Copied the whole value.")

        status = tk.StringVar(value="")
        ttk.Button(row, text="Copy All", command=copy_all, style="Accent.TButton").pack(side=tk.LEFT)
        ttk.Checkbutton(row, text="Wrap long lines", variable=wrap_var, command=toggle_wrap).pack(side=tk.LEFT, padx=10)
        if hasattr(self, "texttool_input_text"):
            ttk.Button(row, text="Send to Text Tools",
                       command=lambda: (self._send_to_texttools(text), win.destroy())).pack(side=tk.LEFT)
        ttk.Label(row, textvariable=status, style="Muted.TLabel").pack(side=tk.LEFT, padx=10)
        ttk.Button(row, text="Close", command=win.destroy).pack(side=tk.RIGHT)
        win.bind("<Escape>", lambda e: win.destroy())
        longest = max((len(l.expandtabs(4)) for l in text.split("\n")), default=40)
        width = min(int(self.winfo_width() * 0.9) or 1100, max(640, font.measure("x") * min(longest, 160) + 60))
        height = min(int(self.winfo_height() * 0.85) or 720,
                     max(300, font.metrics("linespace") * min(lines, 32) + 150))
        win.geometry(f"{width}x{height}")
        win.minsize(480, 260)
        self._center_dialog_over_app(win)
        box.focus_set()
        return win

    def _ws_parse_raw(self, raw, override_label):
        """Parse one log's text; returns (result, status_text)."""
        forced_profile_id = None
        if override_label and override_label != self.PROFILE_OVERRIDE_AUTO:
            forced_profile_id = self._mapping_profile_id_by_label.get(override_label)
        result = self.mapper.parse(raw, forced_profile_id=forced_profile_id)
        status = f"Detected: {result['label']}" if result["label"] else "Could not parse input."
        if result["warnings"]:
            status += "  |  " + " ".join(result["warnings"])
        return result, status

    def parse_logs(self):
        if self.mapper is None:
            messagebox.showerror("Field Mapping Error", "field_mappings.json failed to load; parsing is unavailable.")
            return
        raw = self.raw_logs_text.get("1.0", tk.END)
        # Several separate log entries in one box? Offer to give each its
        # own tab - otherwise only the first would be parsed (or, for
        # pretty-printed ones pasted back to back, their fields mixed).
        entries = split_log_entries(raw)
        room = self.WS_MAX_LOGS - len(self.ws_logs) + 1
        if 2 <= len(entries) <= self.WS_MAX_LOGS and len(entries) <= room and messagebox.askyesno(
            "Several Logs Found",
            f"This box contains {len(entries)} separate log entries.\n\n"
            f"Put each in its own log tab and parse them all?", parent=self,
        ):
            self._ws_split(entries)
            return
        result, status = self._ws_parse_raw(raw, self.profile_override_var.get())
        self.extracted = result["canonical"]
        self.field_order = result.get("field_order", list(CANONICAL_FIELDS))
        self._populate_fields_tree()
        self.last_profile_label = result["label"] or ""
        self.parse_status_var.set(status)
        self._ws_refresh_header()
        self.plugins.emit("log_parsed", dict(self.extracted))
        if not result["matched"] and result["label"]:
            messagebox.showinfo(
                "Unrecognized Log Format",
                "No known log profile matched this log, so generic field "
                "matching was used. Review the extracted fields for "
                "accuracy, and consider adding a profile for this log "
                "source in the Mappings tab.",
            )

    def _context_data(self):
        data = dict(self.extracted)
        # Makes the analyst's free-form analysis text available as
        # #analysis / {analysis} in templates - most useful for "Insert
        # Filled Template", so a template can pull in whatever's already
        # been typed in the Analysis box instead of the analyst re-typing
        # or copy/pasting it in by hand.
        data["analysis"] = self.analysis_text.get("1.0", tk.END).strip()
        return data

    # ---- Workspace log tabs (Log 1 / Log 2 / ...) ----

    WS_MAX_LOGS = 5

    def _ws_blank_log(self, raw=""):
        return {"raw": raw, "override": self.PROFILE_OVERRIDE_AUTO,
                "extracted": {k: "" for k in CANONICAL_FIELDS}, "field_order": list(CANONICAL_FIELDS),
                "profile": "", "status": "No logs parsed yet."}

    def _ws_store_active(self):
        """Copy the on-screen log (text, profile choice, parse result) back
        into self.ws_logs before switching away or saving."""
        self.ws_logs[self.ws_active] = {
            "raw": self.raw_logs_text.get("1.0", "end-1c"),
            "override": self.profile_override_var.get(),
            "extracted": dict(self.extracted), "field_order": list(self.field_order),
            "profile": self.last_profile_label, "status": self.parse_status_var.get(),
        }

    def _ws_show(self, index):
        log = self.ws_logs[index]
        self.ws_active = index
        self.raw_logs_text.delete("1.0", tk.END)
        self.raw_logs_text.insert("1.0", log["raw"])
        self.raw_logs_text.edit_reset()
        self.profile_override_var.set(log["override"])
        self.extracted = dict(log["extracted"])
        self.field_order = list(log["field_order"])
        self.last_profile_label = log["profile"]
        self.parse_status_var.set(log["status"])
        self._populate_fields_tree()
        self._ws_refresh_header()

    def _ws_switch(self, index):
        if index == self.ws_active or not 0 <= index < len(self.ws_logs):
            return
        self._ws_store_active()
        self._ws_show(index)
        self.plugins.emit("log_parsed", dict(self.extracted))

    def _ws_add_log(self):
        if len(self.ws_logs) >= self.WS_MAX_LOGS:
            messagebox.showinfo("Too Many Logs", f"An incident can have up to {self.WS_MAX_LOGS} logs.", parent=self)
            return
        self._ws_store_active()
        self.ws_logs.append(self._ws_blank_log())
        self._ws_show(len(self.ws_logs) - 1)
        self.raw_logs_text.focus_set()

    def _ws_remove_log(self):
        if len(self.ws_logs) < 2:
            return
        n = self.ws_active + 1
        if self.raw_logs_text.get("1.0", "end-1c").strip() and not messagebox.askyesno(
                "Remove Log", f"Remove Log {n} and its parsed fields from this incident?", parent=self):
            return
        del self.ws_logs[self.ws_active]
        self._ws_show(max(0, self.ws_active - 1))
        self.plugins.emit("log_parsed", dict(self.extracted))

    def _ws_split(self, entries):
        """One tab per entry (the current tab gets the first), each parsed."""
        self._ws_store_active()
        first = self.ws_active
        for i, raw in enumerate(entries):
            log = self._ws_blank_log(raw)
            if i == 0:
                log["override"] = self.ws_logs[first]["override"]
            result, status = self._ws_parse_raw(raw, log["override"])
            log.update(extracted=result["canonical"], status=status, profile=result["label"] or "",
                       field_order=result.get("field_order", list(CANONICAL_FIELDS)))
            if i == 0:
                self.ws_logs[first] = log
            else:
                self.ws_logs.insert(first + i, log)
        self._ws_show(first)
        self.plugins.emit("log_parsed", dict(self.extracted))

    def _ws_reset(self):
        self.ws_logs = [self._ws_blank_log()]
        self._ws_show(0)

    def _ws_refresh_header(self):
        """Redraw the Log chips and the Extracted Fields title."""
        if not hasattr(self, "ws_chips_frame"):
            return
        for child in self.ws_chips_frame.winfo_children():
            child.destroy()
        many = len(self.ws_logs) > 1
        if many:
            for i, log in enumerate(self.ws_logs):
                ttk.Button(self.ws_chips_frame, text=f"Log {i + 1}", width=6,
                           style="ChipOn.TButton" if i == self.ws_active else "Chip.TButton",
                           command=lambda i=i: self._ws_switch(i)).pack(side=tk.LEFT, padx=(0, 3))
        if len(self.ws_logs) < self.WS_MAX_LOGS:
            ttk.Button(self.ws_chips_frame, text="+" if many else "+ Log", width=2 if many else 6,
                       style="Chip.TButton", command=self._ws_add_log).pack(side=tk.LEFT, padx=(0, 3))
        if many:
            ttk.Button(self.ws_chips_frame, text="\u2715", style="Chip.TButton", width=2,
                       command=self._ws_remove_log).pack(side=tk.LEFT)
        title = "Extracted Fields"
        if many:
            title += f" - Log {self.ws_active + 1}" + (f" ({self.last_profile_label})" if self.last_profile_label else "")
        self.ws_fields_title.configure(text=title)

    def _ws_all_logs_text(self):
        """Every log's text, labeled when there's more than one (for Ask
        AI and the saved incident's searchable raw_logs)."""
        self._ws_store_active()
        if len(self.ws_logs) == 1:
            return self.ws_logs[0]["raw"]
        return "\n\n".join(f"===== Log {n}" + (f" ({l['profile']})" if l["profile"] else "")
                             + f" =====\n{l['raw'].strip()}"
                             for n, l in enumerate(self.ws_logs, 1) if l["raw"].strip())

    def _auto_title(self):
        bits = []
        if self.extracted.get("event_type"):
            bits.append(self.extracted["event_type"])
        who = self.extracted.get("host") or self.extracted.get("user")
        if who:
            bits.append(who)
        if bits:
            return " - ".join(bits)
        return "Incident " + datetime.now().strftime("%Y-%m-%d %H:%M")

    def insert_filled_template(self):
        sel = self.template_combo_var.get()
        tid = self._template_id_by_label.get(sel)
        if not tid:
            messagebox.showwarning("No Template Selected", "Choose a template first.")
            return
        tmpl = self.db.get_template(tid)
        if not tmpl:
            return
        filled = fill_template(tmpl["body"], self._context_data())
        self._append_output(f"{filled}\n")

    def insert_analysis(self):
        text = self.analysis_text.get("1.0", tk.END).strip()
        if text:
            text = fill_template(text, self._context_data())
            self._append_output(f"{text}\n")

    def insert_field_summary(self):
        lines = [f"{field_label(k)}: {self.extracted[k]}" for k in self.field_order if self.extracted.get(k)]
        if not lines and self.raw_logs_text.get("1.0", tk.END).strip():
            # Nothing parsed yet, but there's a log pasted and waiting -
            # parse it automatically rather than making the analyst click
            # Parse Logs first just to reach this summary.
            self.parse_logs()
            lines = [f"{field_label(k)}: {self.extracted[k]}" for k in self.field_order if self.extracted.get(k)]
        if not lines:
            messagebox.showinfo("Nothing to Insert", "No extracted fields yet - parse a log first.")
            return
        self._append_output("_____________\nAlert Details:\n\n" + "\n".join(lines) + "\n")

    def insert_raw_log(self):
        # Same separator/header/blank-line format as Extracted Fields
        # Summary - this is the fallback an analyst reaches for when a log
        # doesn't have fields worth extracting, so the two should look
        # consistent in the final ticket write-up.
        raw = self.raw_logs_text.get("1.0", tk.END).strip()
        if raw:
            self._append_output("_____________\nAlert Details:\n\n" + f"{raw}\n")

    def resolve_tags_in_output(self):
        """Re-run #tag / {field} substitution against the current output
        text using whatever fields are currently parsed. Lets an analyst
        type tags like #source_ip directly into their notes and resolve
        them in place, not just when inserting a template."""
        text = self.output_text.get("1.0", tk.END)
        filled = fill_template(text, self._context_data())
        if filled != text:
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert(tk.END, filled.rstrip("\n") + "\n" if text.strip() else filled)
            self.parse_status_var.set("Tags resolved in output.")
        else:
            self.parse_status_var.set("No recognized tags found to resolve.")

    def remove_unresolved_tags_in_output(self):
        """Delete every #tag/{field}/[field] placeholder still sitting
        unresolved in the output box (the same ones flagged yellow by
        _highlight_unresolved_tags) instead of leaving them as stray
        literal text - for a placeholder that just isn't going to be
        filled in (an analyst typed #analysis into a template that
        didn't end up needing it, say) rather than one that's missing a
        value it should have."""
        text = self.output_text.get("1.0", tk.END)
        cleaned = remove_unresolved_tags(text, self._known_tag_fields())
        if cleaned != text:
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert(tk.END, cleaned.rstrip("\n") + "\n" if text.strip() else cleaned)
            self.parse_status_var.set("Removed unresolved tags from output.")
        else:
            self.parse_status_var.set("No unresolved tags found to remove.")

    def _append_output(self, text):
        if self.output_text.get("1.0", tk.END).strip():
            self.output_text.insert(tk.END, "\n" + text)
        else:
            self.output_text.insert(tk.END, text)
        self.output_text.see(tk.END)

    def copy_analysis(self):
        text = self.analysis_text.get("1.0", tk.END)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.parse_status_var.set("Analysis copied to clipboard.")

    def copy_output(self):
        text = self.output_text.get("1.0", "end-1c")
        issues = check_output_before_copy(text, self._known_tag_fields())
        if issues:
            listed = "\n".join(f"\u2022 {msg}" for msg, _spans in issues)
            if not messagebox.askyesno(
                    "Check Before Copying",
                    f"Before this goes into a ticket:\n\n{listed}\n\nCopy anyway?", parent=self):
                self._mark_copy_issues(issues)
                self.parse_status_var.set("Not copied - the things to check are highlighted in the output.")
                return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.parse_status_var.set("Output copied to clipboard." + (" (copied with warnings)" if issues else ""))

    def _mark_copy_issues(self, issues):
        """Highlight what check_output_before_copy found and scroll to the first one."""
        w = self.output_text
        w.tag_remove("copy_check", "1.0", tk.END)
        first = None
        for _msg, spans in issues:
            for start, end in spans:
                w.tag_add("copy_check", f"1.0+{start}c", f"1.0+{end}c")
                first = start if first is None else min(first, start)
        w.tag_raise("unresolved_tag")
        if first is not None:
            w.see(f"1.0+{first}c")

    def export_output(self):
        text = self.output_text.get("1.0", tk.END)
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text file", "*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)

    def new_incident(self):
        self.current_incident_id = None
        self.current_incident_title = None
        self.analysis_text.delete("1.0", tk.END)
        self.output_text.delete("1.0", tk.END)
        # Back to a single, empty log with the profile override on
        # Auto-detect - otherwise a profile forced for the previous
        # incident's log would silently be forced onto the next one.
        self._ws_reset()
        self.incident_status_var.set("Unsaved incident")
        # A conversation belongs to one incident - start fresh for the new one.
        self._ask_ai_reset_conversation()

    def clear_all(self):
        """Clear the raw logs, extracted fields, analysis, and output
        boxes in one shot. Unlike New Incident, this does NOT detach from
        whatever incident is currently loaded (its id/title are left
        alone) - it's just a quick way to wipe the workspace and start
        typing again, e.g. after copying the output elsewhere. Use New
        Incident instead if you want a completely fresh, unsaved
        incident."""
        self.analysis_text.delete("1.0", tk.END)
        self.output_text.delete("1.0", tk.END)
        self._ws_reset()

    def save_incident(self):
        # A brand-new incident gets an auto-generated title (event type +
        # host/user). An incident that's already been saved keeps
        # whatever title it currently has - including one the analyst set
        # via Rename - instead of silently overwriting it with a
        # recomputed auto-title on every save.
        title = self.current_incident_title if (self.current_incident_id and self.current_incident_title) else self._auto_title()
        raw_logs = self._ws_all_logs_text()          # also stores the on-screen log
        analysis = self.analysis_text.get("1.0", tk.END)
        output = self.output_text.get("1.0", tk.END)
        # "canonical"/"field_order" stay as Log 1's for older versions;
        # "logs" holds every log so each comes back in its own tab.
        first = self.ws_logs[0]
        stored = {"canonical": first["extracted"], "field_order": first["field_order"]}
        if len(self.ws_logs) > 1:
            stored["logs"] = [{k: log[k] for k in ("raw", "override", "extracted", "field_order", "profile", "status")}
                              for log in self.ws_logs]
            stored["active"] = self.ws_active
        extracted_json = json.dumps(stored)

        if self.current_incident_id:
            self.db.update_incident(self.current_incident_id, title, raw_logs, analysis, output, extracted_json)
        else:
            self.current_incident_id = self.db.add_incident(title, raw_logs, analysis, output, extracted_json)

        self.current_incident_title = title
        self._refresh_incident_list()
        self.plugins.emit("incident_saved", self.current_incident_id)
        self.incident_status_var.set(f"Saved: {title}")
        messagebox.showinfo("Saved", f"Incident '{title}' saved.")

    def load_incident_into_workspace(self, incident):
        self.current_incident_id = incident["id"]
        self.current_incident_title = incident["title"]
        self.last_profile_label = ""
        self.analysis_text.delete("1.0", tk.END)
        self.analysis_text.insert(tk.END, incident["analysis"] or "")
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert(tk.END, incident["output"] or "")
        try:
            stored = json.loads(incident["extracted_json"] or "{}")
            if isinstance(stored, dict) and "canonical" in stored:
                self.extracted = stored.get("canonical", {})
                self.field_order = stored.get("field_order") or list(self.extracted.keys()) or list(CANONICAL_FIELDS)
            else:
                self.extracted = stored if isinstance(stored, dict) else {}
                self.field_order = list(self.extracted.keys()) or list(CANONICAL_FIELDS)
            for k in CANONICAL_FIELDS:
                self.extracted.setdefault(k, "")
        except json.JSONDecodeError:
            stored = {}
            self.extracted = {k: "" for k in CANONICAL_FIELDS}
            self.field_order = list(CANONICAL_FIELDS)
        saved_logs = stored.get("logs") if isinstance(stored, dict) else None
        if isinstance(saved_logs, list) and saved_logs:
            self.ws_logs = []
            for item in saved_logs[:self.WS_MAX_LOGS]:
                log = self._ws_blank_log()
                if isinstance(item, dict):
                    log.update({k: item[k] for k in log if k in item})
                self.ws_logs.append(log)
            active = stored.get("active", 0)
            self._ws_show(active if isinstance(active, int) and 0 <= active < len(self.ws_logs) else 0)
        else:
            log = self._ws_blank_log(incident["raw_logs"] or "")
            log.update(extracted=dict(self.extracted), field_order=list(self.field_order),
                       status="Loaded saved incident.")
            self.ws_logs = [log]
            self._ws_show(0)
        self.incident_status_var.set(f"Loaded: {incident['title']}")
        self.notebook.select(self.workspace_tab)
        self.plugins.emit("incident_loaded", incident["id"])

    # ---- Templates tab ----

    # ---- Templates tab ----
    # One place for every kind of reusable text in the app: ticket
    # templates (Escalation / False Positive, used by Incident Workspace),
    # query templates (KQL / LEQL, used by Query Builder), and Ask AI
    # prompts plus the AI instruction wording. Each kind still lives in its
    # own table (so existing data and sharing formats are untouched); this
    # tab just presents them as one list with a type-aware edit form. Tree
    # row ids are "<kind>:<id>" - t (ticket), q (query), a (AI prompt),
    # i (AI instruction, keyed by name instead of number).

    TMPL_TYPE_ESCALATION = "ESC"
    TMPL_TYPE_FP = "FP"
    TMPL_TYPE_KQL = "Query - KQL"
    TMPL_TYPE_LEQL = "Query - LEQL"
    TMPL_TYPE_AI = "AI Prompt"
    TMPL_TYPE_AI_INSTR = "AI Instruction"
    TMPL_FILTERS = [
        ("All", "all"), ("ESC", "escalation"), ("FP", "false_positive"),
        ("Query", "query"), ("AI", "ai"),
    ]

    def _tmpl_kind_of_type(self, type_label):
        if type_label in (self.TMPL_TYPE_ESCALATION, self.TMPL_TYPE_FP):
            return "ticket"
        if type_label in (self.TMPL_TYPE_KQL, self.TMPL_TYPE_LEQL):
            return "query"
        if type_label == self.TMPL_TYPE_AI_INSTR:
            return "instr"
        return "ai"

    def _build_templates_tab(self):
        # Same list + editor layout as the Notes tab: filter and list
        # actions sit with the list on the left, the editor on the right.
        paned = ttk.PanedWindow(self.templates_tab, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        left = ttk.Frame(paned)
        paned.add(left, weight=1)
        filter_row = ttk.Frame(left)
        filter_row.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(filter_row, text="Show:").pack(side=tk.LEFT)
        self.tmpl_filter_var = tk.StringVar(value="all")
        for label, val in self.TMPL_FILTERS:
            ttk.Radiobutton(
                filter_row, text=label, value=val, variable=self.tmpl_filter_var, command=self._refresh_template_tree,
            ).pack(side=tk.LEFT, padx=(8, 0))
        list_btns, _ = self._button_grid(left, [
            ("New", self._new_template),
            ("Delete", self._delete_template),
            ("Export...", self._export_templates),
            ("Import...", self._import_templates),
        ])
        list_btns.pack(side=tk.BOTTOM, fill=tk.X, pady=(6, 0))
        columns = ("type", "name", "detail")
        self.tmpl_tree = ttk.Treeview(left, columns=columns, show="headings", height=20, selectmode="extended")
        self.tmpl_tree.heading("type", text="Type")
        self.tmpl_tree.heading("name", text="Name")
        self.tmpl_tree.heading("detail", text="Details")
        self.tmpl_tree.column("type", width=70, stretch=False)
        self.tmpl_tree.column("name", width=220)
        self.tmpl_tree.column("detail", width=120)
        self.tmpl_tree.pack(fill=tk.BOTH, expand=True)
        self.tmpl_tree.bind("<<TreeviewSelect>>", self._on_template_select)

        right = ttk.Frame(paned, padding=(8, 0, 0, 0))
        paned.add(right, weight=2)

        # Label | field grid; every field stretches with the pane so
        # nothing runs off the right edge.
        form = ttk.Frame(right)
        form.pack(fill=tk.X, pady=(0, 4))
        form.columnconfigure(1, weight=1)
        ttk.Label(form, text="Type:").grid(row=0, column=0, sticky="w", pady=2)
        self.tmpl_type_var = tk.StringVar(value=self.TMPL_TYPE_ESCALATION)
        self.tmpl_type_combo = ttk.Combobox(form, textvariable=self.tmpl_type_var, state="readonly", width=16)
        self.tmpl_type_combo.grid(row=0, column=1, padx=(8, 0), pady=2, sticky="w")
        self.tmpl_type_combo.bind("<<ComboboxSelected>>", self._on_tmpl_type_changed)
        ttk.Label(form, text="Name:").grid(row=1, column=0, sticky="w", pady=2)
        self.tmpl_name_var = tk.StringVar()
        self.tmpl_name_entry = ttk.Entry(form, textvariable=self.tmpl_name_var, width=20)
        self.tmpl_name_entry.grid(row=1, column=1, padx=(8, 0), pady=2, sticky="ew")

        # Type-specific row: only the part matching the chosen type is
        # shown (see _on_tmpl_type_changed).
        self.tmpl_alert_label = ttk.Label(form, text="Alert Type:")
        self.tmpl_alert_type_var = tk.StringVar()
        self.tmpl_alert_entry = ttk.Entry(form, textvariable=self.tmpl_alert_type_var, width=20)
        self.tmpl_profile_label = ttk.Label(form, text="Profile:")
        self.tmpl_profile_var = tk.StringVar(value=self.QUERY_GENERIC_PROFILE_LABEL)
        self.tmpl_profile_combo = ttk.Combobox(form, textvariable=self.tmpl_profile_var, state="readonly", width=20)
        self.tmpl_structured_var = tk.BooleanVar(value=False)
        self.tmpl_structured_check = ttk.Checkbutton(
            form, variable=self.tmpl_structured_var, text="Ask for a structured answer",
        )
        self.tmpl_structured_info = self._info_icon(
            form, "Adds the structured-answer instructions (Verdict / Confidence / Evidence / "
            "Gaps / Next steps) so the response can be inserted section by section.",
        )

        self.tmpl_help_var = tk.StringVar(value="")
        self._section_header(right, "Body", info=lambda: self.tmpl_help_var.get(), pady=(6, 4))
        self.tmpl_body_text = tk.Text(right, height=22, wrap="word", undo=True, font=(FONT_FAMILY, 10), borderwidth=0)
        self.tmpl_body_text.pack(fill=tk.BOTH, expand=True)
        self._text_widgets.append((self.tmpl_body_text, FONT_FAMILY, 0))

        save_row = ttk.Frame(right)
        save_row.pack(fill=tk.X, pady=(6, 0), side=tk.BOTTOM, before=self.tmpl_body_text)
        ttk.Button(save_row, text="Save Template", command=self._save_template, style="Accent.TButton").pack(side=tk.LEFT)
        self.tmpl_restore_btn = ttk.Button(save_row, text="Restore Default", command=self._restore_tmpl_default)
        # Only shown while an AI Instruction is selected (see _on_tmpl_type_changed).

        self._tmpl_selected = None  # ("t"|"q"|"a", id) or ("i", key) or None for a new, unsaved item
        self._tmpl_set_type_choices(None)
        self._on_tmpl_type_changed()

    def _tmpl_set_type_choices(self, selected_kind):
        """Which Type values the dropdown offers: any kind for a new item,
        but an existing item can only switch within its own kind
        (Escalation <-> False Positive, KQL <-> LEQL) - converting between
        kinds would mean moving it between tables, which isn't worth the
        risk; make a new one instead."""
        combo = self.tmpl_type_combo
        self.tmpl_name_entry.config(state="normal")
        if selected_kind is None:
            combo.config(state="readonly", values=[
                self.TMPL_TYPE_ESCALATION, self.TMPL_TYPE_FP, self.TMPL_TYPE_KQL, self.TMPL_TYPE_LEQL, self.TMPL_TYPE_AI,
            ])
        elif selected_kind == "ticket":
            combo.config(state="readonly", values=[self.TMPL_TYPE_ESCALATION, self.TMPL_TYPE_FP])
        elif selected_kind == "query":
            combo.config(state="readonly", values=[self.TMPL_TYPE_KQL, self.TMPL_TYPE_LEQL])
        elif selected_kind == "ai":
            combo.config(state="readonly", values=[self.TMPL_TYPE_AI])
        else:  # instr: fixed name and type, only the text is editable
            combo.config(state="disabled", values=[self.TMPL_TYPE_AI_INSTR])
            self.tmpl_name_entry.config(state="disabled")

    def _on_tmpl_type_changed(self, event=None):
        kind = self._tmpl_kind_of_type(self.tmpl_type_var.get())
        for w in (
            self.tmpl_alert_label, self.tmpl_alert_entry, self.tmpl_profile_label,
            self.tmpl_profile_combo, self.tmpl_structured_check, self.tmpl_structured_info,
        ):
            w.grid_forget()
        if kind == "ticket":
            self.tmpl_alert_label.grid(row=2, column=0, sticky="w", pady=2)
            self.tmpl_alert_entry.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=2)
        elif kind == "query":
            self.tmpl_profile_label.grid(row=2, column=0, sticky="w", pady=2)
            self.tmpl_profile_combo.grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=2)
        elif kind == "ai":
            self.tmpl_structured_check.grid(row=2, column=0, columnspan=2, sticky="w", pady=2)
            self.tmpl_structured_info.grid(row=2, column=2, sticky="w", padx=(6, 0), pady=2)
        if kind == "instr":
            self.tmpl_restore_btn.pack(side=tk.LEFT, padx=6)
        else:
            self.tmpl_restore_btn.pack_forget()

        if kind == "ticket":
            common_fields = ", ".join("{%s}" % k for k in CANONICAL_FIELDS)
            help_text = (
                "Body supports two placeholder styles: {field} (shows [field] if "
                "missing - use for things that must be filled in) and #field "
                "(inline tag, e.g. \"from #source_ip\" - left as-is if the field "
                "isn't available, so plain text with '#' is never corrupted). "
                "Common cross-source fields work for any log type: "
                f"{common_fields}. Source-specific fields (e.g. #geoip_city, "
                "#device_compliant, #rule_name, #forward_to, #process_sha256, "
                "#process_signing_status) become available after parsing a log "
                "of that type - check the Extracted Fields table in the Incident "
                "Workspace tab for the exact names. Add your own fields for a new "
                "alert type in the Mappings tab. #analysis / {analysis} "
                "pulls in whatever's currently typed in the Analysis box, so a "
                "template can fold your write-up in directly when you click "
                "'Insert Filled Template'."
            )
        elif kind == "query":
            help_text = (
                "A query for the Query tab. It's listed for a value sent there when that value "
                "fills at least one of its placeholders: {user}, {username} (jdoe from "
                "jdoe@contoso.com or CONTOSO\\jdoe), {email}, {email_domain}, {host}, {ip}, {hash}, "
                "{md5}, {sha1}, {sha256}, {domain}, {url}, or {value} (the value as given, any type). "
                "Values are escaped for you, and get quotes added if the placeholder has none "
                "(where(account=#account) becomes where(account=\"Jane Doe\")). Older field placeholders (#src_ip, #user, #host, "
                "#process_sha256) still work. Anything a value can't fill (e.g. #parent_process) is "
                "highlighted in the Query tab for the analyst to fill in. Profile is optional and only "
                "used for organizing."
            )
        elif kind == "ai":
            help_text = (
                "A starting question for the Ask AI tab: pick it there and it fills "
                "the Question box (still editable). Like everything else Ask AI "
                "sends, it's sanitized first - so write it generically and don't put "
                "real names, IPs or hosts in it. Tick \"structured answer\" to also "
                "ask for the Verdict / Confidence / Evidence / Gaps / Next steps "
                "layout (wording below under \"AI structured answer format\"), which "
                "is what lets Ask AI insert just the verdict or just the next steps."
            )
        else:
            if self._tmpl_selected and self._tmpl_selected[1] == "ai_structure":
                help_text = (
                    "Added after the header, only for prompts marked \"structured\". Ask "
                    "AI can offer \"Verdict + Evidence\" / \"Next steps\" inserts only if "
                    "answers keep these exact headings (VERDICT, CONFIDENCE, EVIDENCE, "
                    "GAPS, NEXT STEPS), each followed by a colon. Restore Default undoes "
                    "your changes."
                )
            else:
                help_text = (
                    "Opens the FIRST message of every Ask AI conversation (you always see "
                    "it in the request preview before anything is sent). The detected log "
                    "type is added after it automatically. Keep the line explaining that "
                    "sensitive values appear as REDACTED - without it the AI may try to "
                    "guess or invent them. Restore Default undoes your changes."
                )
        self.tmpl_help_var.set(help_text)

    def _refresh_template_lists(self):
        self._refresh_template_tree()
        self._refresh_template_combo()
        # Other tabs that draw from this library keep their own pickers.
        if hasattr(self, "query_results_frame"):
            self._query_render()
        if hasattr(self, "ask_ai_template_combo"):
            self._ask_ai_refresh_templates()

    def _refresh_template_tree(self):
        for row in self.tmpl_tree.get_children():
            self.tmpl_tree.delete(row)
        flt = self.tmpl_filter_var.get()
        rows = []  # (iid, type label, name, details)
        if flt in ("all", "escalation", "false_positive"):
            for t in self.db.list_templates(None if flt == "all" else flt):
                rows.append((f"t:{t['id']}", CATEGORY_TO_LABEL.get(t["category"], t["category"]), t["name"], t["alert_type"] or ""))
        if flt in ("all", "query"):
            for t in self.db.list_query_templates():
                profile_label = self._query_profile_id_to_label.get(t["profile_id"], t["profile_id"] or self.QUERY_GENERIC_PROFILE_LABEL)
                type_label = self.TMPL_TYPE_KQL if t["syntax"] == "kql" else self.TMPL_TYPE_LEQL
                rows.append((f"q:{t['id']}", type_label, t["label"], profile_label))
        if flt in ("all", "ai"):
            for p in self.db.list_ai_prompts():
                rows.append((f"a:{p['id']}", self.TMPL_TYPE_AI, p["name"], "Structured answer" if p["structured"] else ""))
            for key, (label, _default) in AI_TEXT_ITEMS.items():
                rows.append((f"i:{key}", self.TMPL_TYPE_AI_INSTR, label, "Customized" if self.db.get_app_text(key) is not None else "Default"))
        for i, (iid, type_label, name, detail) in enumerate(rows):
            self.tmpl_tree.insert("", tk.END, iid=iid, values=(type_label, name, detail), tags=self._zebra_tags(i))

    def _widen_template_combo_popdown(self):
        """Widen just the Template combobox's dropdown POPUP list (not
        the closed-state field, which stays narrow on purpose so the row
        fits a split-screen layout - see where template_combo is
        created) to fit the longest currently-listed template name, so a
        long name is never cut off just because the row itself has to
        stay compact. ttk::combobox has no public option for a
        popup-only width, so this reaches into its internal popdown
        window - a well-known, widely-used workaround for this exact
        limitation.

        Setting the internal listbox's -width alone is NOT enough: ttk
        sizes the popdown as a real toplevel window via `wm geometry`,
        computed from the closed-state combobox width, in
        ttk::combobox::PostPosition - and that runs AFTER -postcommand
        fires, so it clips/overrides a wider listbox back down to the
        narrow field width. Confirmed live (screenshot) that widening
        only the listbox left the visible popup unchanged. The fix is to
        also re-widen the popdown toplevel itself via `wm geometry`,
        scheduled slightly after PostPosition has already run (via
        after()) so our geometry change is the one that sticks.
        Everything is wrapped in try/except so a ttk internals
        difference on some platform/version can never crash the app;
        worst case the popup just stays at its default width."""
        try:
            values = self.template_combo["values"]
            longest = max((len(v) for v in values), default=22)
            popdown = self.template_combo.tk.eval(f"ttk::combobox::PopdownWindow {self.template_combo}")
            listbox = f"{popdown}.f.l"
            self.template_combo.tk.call(listbox, "configure", "-width", max(22, longest + 2))

            def _fix_popdown_geometry():
                try:
                    req_w = int(self.template_combo.tk.call("winfo", "reqwidth", listbox))
                    cur_geo = self.template_combo.tk.call("wm", "geometry", popdown)
                    m = re.match(r"(\d+)x(\d+)\+(-?\d+)\+(-?\d+)", cur_geo)
                    if m:
                        w, h, x, y = m.groups()
                        x = int(x)
                        # Keep the popup inside the app window: cap its
                        # width to the window and slide it left if it
                        # would run past the right edge (the cause of
                        # long names appearing cut off).
                        left = self.winfo_rootx()
                        right = left + self.winfo_width()
                        new_w = min(max(int(w), req_w + 20), max(200, right - left))
                        if x + new_w > right:
                            x = max(left, right - new_w)
                        self.template_combo.tk.call("wm", "geometry", popdown, f"{new_w}x{h}+{x}+{y}")
                except tk.TclError:
                    pass

            self.template_combo.after(10, _fix_popdown_geometry)
        except tk.TclError:
            pass

    def _refresh_template_combo(self):
        templates = self.db.list_templates()
        self._template_id_by_label = {}
        labels = []
        for t in templates:
            label = f"[{CATEGORY_TO_LABEL.get(t['category'], t['category'])}] {t['name']}"
            labels.append(label)
            self._template_id_by_label[label] = t["id"]
        self.template_combo["values"] = labels
        if labels and self.template_combo_var.get() not in labels:
            self.template_combo_var.set(labels[0])

    @staticmethod
    def _tmpl_parse_iid(iid):
        """'t:5' -> ('t', 5); 'i:ai_header' -> ('i', 'ai_header')."""
        kind, _, ref = iid.partition(":")
        return (kind, ref) if kind == "i" else (kind, int(ref))

    def _tmpl_set_form(self, type_label, name, alert_type="", profile_label=None, structured=False, body=""):
        self.tmpl_type_var.set(type_label)
        self.tmpl_name_var.set(name)
        self.tmpl_alert_type_var.set(alert_type)
        self.tmpl_profile_var.set(profile_label or self.QUERY_GENERIC_PROFILE_LABEL)
        self.tmpl_structured_var.set(bool(structured))
        self.tmpl_body_text.delete("1.0", tk.END)
        self.tmpl_body_text.insert(tk.END, body)

    def _on_template_select(self, event):
        sel = self.tmpl_tree.selection()
        if not sel:
            return
        kind, ref = self._tmpl_parse_iid(sel[0])
        if kind == "t":
            t = self.db.get_template(ref)
            if not t:
                return
            self._tmpl_selected = (kind, ref)
            self._tmpl_set_type_choices("ticket")
            self._tmpl_set_form(CATEGORY_TO_LABEL.get(t["category"], self.TMPL_TYPE_ESCALATION), t["name"], alert_type=t["alert_type"] or "", body=t["body"])
        elif kind == "q":
            t = self.db.get_query_template(ref)
            if not t:
                return
            self._tmpl_selected = (kind, ref)
            self._tmpl_set_type_choices("query")
            self._tmpl_set_form(
                self.TMPL_TYPE_KQL if t["syntax"] == "kql" else self.TMPL_TYPE_LEQL, t["label"],
                profile_label=self._query_profile_id_to_label.get(t["profile_id"], self.QUERY_GENERIC_PROFILE_LABEL), body=t["body"],
            )
        elif kind == "a":
            p = self.db.get_ai_prompt(ref)
            if not p:
                return
            self._tmpl_selected = (kind, ref)
            self._tmpl_set_type_choices("ai")
            self._tmpl_set_form(self.TMPL_TYPE_AI, p["name"], structured=p["structured"], body=p["body"])
        elif kind == "i":
            self._tmpl_selected = (kind, ref)
            self._tmpl_set_type_choices("instr")
            self._tmpl_set_form(self.TMPL_TYPE_AI_INSTR, AI_TEXT_ITEMS[ref][0], body=self.db.get_ai_text(ref))
        self._on_tmpl_type_changed()

    def _new_template(self):
        self._tmpl_selected = None
        self.tmpl_tree.selection_remove(*self.tmpl_tree.selection())
        self._tmpl_set_type_choices(None)
        flt = self.tmpl_filter_var.get()
        default_type = {
            "false_positive": self.TMPL_TYPE_FP, "query": self.TMPL_TYPE_KQL, "ai": self.TMPL_TYPE_AI,
        }.get(flt, self.TMPL_TYPE_ESCALATION)
        self._tmpl_set_form(default_type, "")
        self._on_tmpl_type_changed()

    def _tmpl_select_in_tree(self, kind, ref):
        iid = f"{kind}:{ref}"
        if not self.tmpl_tree.exists(iid):
            # Saved something the current filter hides (e.g. a new KQL
            # query while viewing Escalation) - widen to All so it's visible.
            self.tmpl_filter_var.set("all")
            self._refresh_template_tree()
        if self.tmpl_tree.exists(iid):
            self.tmpl_tree.selection_set(iid)
            self.tmpl_tree.see(iid)

    def _save_template(self):
        type_label = self.tmpl_type_var.get()
        kind = self._tmpl_kind_of_type(type_label)
        name = self.tmpl_name_var.get().strip()
        body = self.tmpl_body_text.get("1.0", tk.END).rstrip("\n")

        if kind == "instr":
            if not body.strip():
                messagebox.showwarning("Empty Text", "This text can't be empty - use Restore Default to go back to the built-in wording.")
                return
            key = self._tmpl_selected[1]
            self.db.set_ai_text(key, body)
            saved = ("i", key)
            shown = AI_TEXT_ITEMS[key][0]
        else:
            if not name:
                messagebox.showwarning("Missing Name", "Enter a name.")
                return
            shown = name
            sel_id = self._tmpl_selected[1] if self._tmpl_selected else None
            if kind == "ticket":
                category = LABEL_TO_CATEGORY.get(type_label, "escalation")
                alert_type = self.tmpl_alert_type_var.get().strip()
                if sel_id:
                    self.db.update_template(sel_id, category, name, alert_type, body)
                else:
                    sel_id = self.db.add_template(category, name, alert_type, body)
                saved = ("t", sel_id)
            elif kind == "query":
                syntax = "kql" if type_label == self.TMPL_TYPE_KQL else "leql"
                profile_id = self._query_profile_label_to_id.get(self.tmpl_profile_var.get(), "")
                if sel_id:
                    self.db.update_query_template(sel_id, syntax, profile_id, name, body)
                else:
                    sel_id = self.db.add_query_template(syntax, profile_id, name, body)
                saved = ("q", sel_id)
            else:  # ai prompt
                if not body.strip():
                    messagebox.showwarning("Empty Prompt", "Enter the prompt text.")
                    return
                if name.lower() == "custom" or self.db.ai_prompt_name_exists(name, exclude_id=sel_id):
                    messagebox.showwarning("Name Already Used", f"There's already an AI prompt named '{name}' (\"Custom\" is reserved). Choose a different name.")
                    return
                structured = self.tmpl_structured_var.get()
                if sel_id:
                    self.db.update_ai_prompt(sel_id, name, body, structured)
                else:
                    sel_id = self.db.add_ai_prompt(name, body, structured)
                saved = ("a", sel_id)

        self._tmpl_selected = saved
        self._refresh_template_lists()
        self._tmpl_select_in_tree(*saved)
        messagebox.showinfo("Saved", f"'{shown}' saved.")

    def _delete_template(self):
        sel = self.tmpl_tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Select an item to delete.")
            return
        kind, ref = self._tmpl_parse_iid(sel[0])
        if kind == "i":
            messagebox.showinfo(
                "Can't Delete", "The AI instruction wording can't be deleted - select it and use Restore Default to undo your changes.",
            )
            return
        if kind == "t":
            row, label = self.db.get_template(ref), "name"
        elif kind == "q":
            row, label = self.db.get_query_template(ref), "label"
        else:
            row, label = self.db.get_ai_prompt(ref), "name"
        if not row:
            return
        if not messagebox.askyesno("Delete", f"Delete '{row[label]}'? This cannot be undone."):
            return
        if kind == "t":
            self.db.delete_template(ref)
        elif kind == "q":
            self.db.delete_query_template(ref)
        else:
            self.db.delete_ai_prompt(ref)
        self._new_template()
        self._refresh_template_lists()

    def _restore_tmpl_default(self):
        if not self._tmpl_selected or self._tmpl_selected[0] != "i":
            return
        key = self._tmpl_selected[1]
        if not messagebox.askyesno("Restore Default", f"Replace your wording for '{AI_TEXT_ITEMS[key][0]}' with the built-in default?"):
            return
        self.db.reset_ai_text(key)
        self._tmpl_set_form(self.TMPL_TYPE_AI_INSTR, AI_TEXT_ITEMS[key][0], body=self.db.get_ai_text(key))
        self._refresh_template_lists()
        self._tmpl_select_in_tree("i", key)

    def _export_templates(self):
        """Export the selected items, or everything if none are selected,
        to one JSON file another analyst can import (ticket templates,
        query templates, AI prompts and any customized AI wording)."""
        sel = self.tmpl_tree.selection()
        selection = None
        if sel:
            selection = {"templates": [], "query_templates": [], "ai_prompts": [], "ai_text": []}
            for iid in sel:
                kind, ref = self._tmpl_parse_iid(iid)
                selection[{"t": "templates", "q": "query_templates", "a": "ai_prompts", "i": "ai_text"}[kind]].append(ref)
        data = self.db.export_all(selection)
        if not data:
            messagebox.showinfo("Nothing to Export", "Nothing to export.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON file", "*.json")],
            initialfile="alertforge_templates.json",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        total = sum(len(v) for v in data.values())
        messagebox.showinfo("Exported", f"Exported {total} item(s) to:\n{path}")

    def _import_templates(self):
        """Import from a JSON file shared by another analyst - the unified
        format from Export, or an older templates-only / query-templates-
        only file. Items are matched by name (ticket templates, AI
        prompts), syntax + label (query templates) or key (AI wording); a
        match is skipped unless the analyst chooses to overwrite it."""
        path = filedialog.askopenfilename(filetypes=[("JSON file", "*.json"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            messagebox.showerror("Import Failed", f"Could not read that file:\n{e}")
            return
        data = normalize_template_import(raw)
        if not data:
            messagebox.showerror("Import Failed", "That file doesn't look like an AlertForge templates export.")
            return

        counts, skipped = self.db.import_all(data)
        imported = sum(counts.values())
        skipped_names = (
            [t.get("name") for t in skipped["templates"]]
            + [f"{(t.get('syntax') or 'kql').upper()}: {t.get('label')}" for t in skipped["query_templates"]]
            + [t.get("name") for t in skipped["ai_prompts"]]
            + [AI_TEXT_ITEMS[k][0] for k in skipped["ai_text"]]
        )
        remaining = len(skipped_names)
        if skipped_names:
            overwrite = messagebox.askyesno(
                "Already Exist",
                f"{len(skipped_names)} item(s) already exist (or differ from your current wording) and were skipped:\n"
                + ", ".join(skipped_names)
                + "\n\nOverwrite them with the imported versions?",
            )
            if overwrite:
                more, _ = self.db.import_all(skipped, overwrite=True)
                imported += sum(more.values())
                remaining = 0

        self._refresh_template_lists()
        msg = f"Imported {imported} item(s)."
        if remaining:
            msg += f" Skipped {remaining} existing item(s)."
        messagebox.showinfo("Import Complete", msg)

    # ---- Query tab (KQL / LEQL) ----
    # Send it a user, host, IP, hash, domain or URL (right-click > Send to
    # Query, or type one in at the top) and it lists every query template
    # that can be filled from that value, ready to read and copy. Several
    # values can be stacked; each gets its own group. Which templates fit
    # which kind of value is decided by their placeholders - see
    # alertforge/queries.py. The templates themselves are edited in the
    # Templates tab.

    QUERY_TYPE_CHOICES = (
        ("Auto-detect", None), ("User", EntityType.USER), ("Email", EntityType.EMAIL),
        ("Host", EntityType.HOST), ("IP", EntityType.IP), ("Hash", EntityType.HASH),
        ("Domain", EntityType.DOMAIN), ("URL", EntityType.URL), ("Text", EntityType.TEXT),
    )
    QUERY_MAX_ENTITIES = 12

    def _build_query_tab(self):
        top = ttk.Frame(self.query_tab, padding=(8, 8, 8, 0))
        top.pack(fill=tk.X)

        self._section_header(
            top, "Look up",
            info="Type or paste a user, host, IP, hash, domain or URL and press Enter. "
            "Or right-click a value anywhere in AlertForge (e.g. a parsed field in "
            "Workspace) and choose Send to Query. Several values can be added; "
            "remove one with its x.",
        )
        entry_row = ttk.Frame(top)
        entry_row.pack(fill=tk.X, pady=(0, 6))
        entry_row.columnconfigure(0, weight=1)
        self.query_value_var = tk.StringVar()
        self.query_value_entry = ttk.Entry(entry_row, textvariable=self.query_value_var)
        self.query_value_entry.grid(row=0, column=0, sticky="ew")
        self.query_value_entry.bind("<Return>", lambda e: self._query_add_typed())
        self.query_type_var = tk.StringVar(value=self.QUERY_TYPE_CHOICES[0][0])
        ttk.Combobox(entry_row, textvariable=self.query_type_var, state="readonly", width=11,
                     values=[c[0] for c in self.QUERY_TYPE_CHOICES]).grid(row=0, column=1, padx=(6, 0))
        ttk.Button(entry_row, text="Add", command=self._query_add_typed, style="Accent.TButton").grid(
            row=0, column=2, padx=(6, 0))
        ttk.Button(entry_row, text="From Workspace", command=self._query_add_from_workspace).grid(
            row=0, column=3, padx=(6, 0))
        ttk.Button(entry_row, text="Clear All", command=self._query_clear_entities).grid(row=0, column=4, padx=(6, 0))

        self.query_chips_frame = WrapToolbar(top)
        self.query_chips_frame.pack(fill=tk.X)

        filter_row = ttk.Frame(top)
        filter_row.pack(fill=tk.X, pady=(6, 4))
        ttk.Label(filter_row, text="Show:").pack(side=tk.LEFT)
        self.query_syntax_filter_var = tk.StringVar(value="all")
        for text, val in (("All", "all"), ("KQL (Sentinel)", "kql"), ("LEQL (Rapid7)", "leql")):
            ttk.Radiobutton(filter_row, text=text, value=val, variable=self.query_syntax_filter_var,
                            command=self._query_render).pack(side=tk.LEFT, padx=(8, 0))
        ttk.Label(filter_row, text="Filter:").pack(side=tk.LEFT, padx=(18, 0))
        self.query_text_filter_var = tk.StringVar()
        filt = ttk.Entry(filter_row, textvariable=self.query_text_filter_var, width=22)
        filt.pack(side=tk.LEFT, padx=(6, 0))
        self.query_text_filter_var.trace_add("write", lambda *a: self._query_schedule_render())
        ttk.Button(filter_row, text="Edit Queries", command=lambda: self._show_tab_by_id("templates")).pack(
            side=tk.RIGHT)
        self._info_icon(
            filter_row,
            "Queries come from the Templates tab (Query templates). A query is listed for a value "
            "when that value fills at least one of its placeholders: {user}, {username} (jdoe "
            "from jdoe@contoso.com or CONTOSO\\jdoe), {email}, {email_domain}, {host}, {ip}, "
            "{hash}, {md5}, {sha1}, {sha256}, {domain}, {url}, or {value} for anything. Older "
            "field placeholders like #src_ip and #user work too. A query that also needs something "
            "else (e.g. #parent_process, or an {ip} when you sent a host) is still listed, with what's "
            "missing highlighted for you to fill in. Always review a query before running it.",
        ).pack(side=tk.RIGHT, padx=(0, 8))

        self.query_status_var = tk.StringVar(value="")
        ttk.Label(top, textvariable=self.query_status_var, style="Muted.TLabel").pack(fill=tk.X)

        # Scrollable list of query cards.
        body = ttk.Frame(self.query_tab, padding=(8, 4, 8, 8))
        body.pack(fill=tk.BOTH, expand=True)
        self.query_canvas = tk.Canvas(body, highlightthickness=0, borderwidth=0)
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.query_canvas.yview)
        self.query_canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.query_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.query_results_frame = ttk.Frame(self.query_canvas)
        self._query_window = self.query_canvas.create_window((0, 0), window=self.query_results_frame, anchor="nw")
        self.query_results_frame.bind(
            "<Configure>", lambda e: self.query_canvas.configure(scrollregion=self.query_canvas.bbox("all")))
        self.query_canvas.bind(
            "<Configure>", lambda e: self.query_canvas.itemconfigure(self._query_window, width=e.width))
        self.query_canvas.bind("<Enter>", lambda e: self.query_canvas.bind_all("<MouseWheel>", self._query_on_wheel))
        self.query_canvas.bind("<Leave>", lambda e: self.query_canvas.unbind_all("<MouseWheel>"))
        for seq, step in (("<Button-4>", -1), ("<Button-5>", 1)):   # Linux wheel
            self.query_canvas.bind_all(seq, lambda e, s=step: self._query_scroll_if_inside(e, s), add="+")

        self.query_entities = []          # in the order added; one tab each
        self.query_active = None          # (type, value) of the tab being shown
        self._query_render_job = None
        self._query_render()

    # -- adding / removing values --

    def _query_receive_entity(self, entity):
        """Send to > Query."""
        self._query_add_entity(entity)

    @staticmethod
    def _query_key(entity):
        return (entity.type, entity.value.lower())

    def _query_add_entity(self, entity, render=True):
        """Add a value as a tab (or go to its tab if it's already there) and show it."""
        if entity is None or not entity.value:
            return False
        key = self._query_key(entity)
        if not any(self._query_key(e) == key for e in self.query_entities):
            self.query_entities.append(entity)
            del self.query_entities[:-self.QUERY_MAX_ENTITIES]   # oldest tabs go first
        self.query_active = key
        if render:
            self._query_render()
        return True

    # Two or more values of one kind (the IPs from an entity table...) also
    # get an "All N" tab: the same queries, each testing every value at once.
    _QUERY_ALL = "__all__"
    _QUERY_PLURALS = {EntityType.IP: "IPs", EntityType.USER: "users", EntityType.HOST: "hosts",
                      EntityType.EMAIL: "emails", EntityType.HASH: "hashes", EntityType.URL: "URLs",
                      EntityType.DOMAIN: "domains", EntityType.TEXT: "values"}

    def _query_group(self, etype):
        return [e for e in self.query_entities if e.type == etype]

    def _query_group_key(self, etype):
        return (self._QUERY_ALL, etype)

    def _query_select_group(self, etype):
        self.query_active = self._query_group_key(etype)
        self._query_render()

    def _query_select(self, entity):
        self.query_active = self._query_key(entity)
        self._query_render()

    def _query_add_typed(self):
        text = self.query_value_var.get().strip()
        if not text:
            return
        forced = dict(self.QUERY_TYPE_CHOICES).get(self.query_type_var.get())
        if forced:
            value = text.strip().strip("\"'")
            entity = Entity(forced, value.lower() if forced == EntityType.HASH else value, "Query tab")
        else:
            entity = detect_entity(text, "Query tab") or text_entity(text, "Query tab")
        if entity is None:
            self.query_status_var.set("Enter a single value (one line).")
            return
        self._query_add_entity(entity)
        self.query_value_var.set("")

    def _query_add_from_workspace(self):
        added = []
        self._ws_store_active()
        pairs = [(k, log["extracted"].get(k, "")) for log in self.ws_logs for k in log["field_order"]]
        for key, val in pairs:
            for ent in entities_from_field(key, val):
                if ent.type != EntityType.TEXT and not any(
                        (e.type, e.value.lower()) == (ent.type, ent.value.lower()) for e in added):
                    added.append(ent)
        if not added:
            self.query_status_var.set("Nothing to add - parse a log in the Workspace tab first.")
            return
        for ent in added[:self.QUERY_MAX_ENTITIES]:
            self._query_add_entity(ent, render=False)
        self.query_active = self._query_key(added[0])
        self._query_render()

    def _query_remove_entity(self, entity):
        idx = self.query_entities.index(entity) if entity in self.query_entities else 0
        self.query_entities = [e for e in self.query_entities if e is not entity]
        if self.query_active == self._query_key(entity):
            # Show the neighbouring tab, like closing a browser tab.
            self.query_active = (self._query_key(self.query_entities[min(idx, len(self.query_entities) - 1)])
                                 if self.query_entities else None)
        self._query_render()

    def _query_clear_entities(self):
        self.query_entities = []
        self.query_active = None
        self.query_value_var.set("")
        self._query_render()

    # -- drawing --

    def _query_schedule_render(self):
        if self._query_render_job is not None:
            self.after_cancel(self._query_render_job)
        self._query_render_job = self.after(250, self._query_render)

    def _query_on_wheel(self, event):
        self.query_canvas.yview_scroll(int(-event.delta / 120) or (-1 if event.delta > 0 else 1), "units")

    def _query_scroll_if_inside(self, event, step):
        w = event.widget
        while w is not None:
            if w is self.query_canvas:
                self.query_canvas.yview_scroll(step, "units")
                return
            w = getattr(w, "master", None)

    def _query_matches(self, entity):
        """[(template, filled, missing)] for one value, after the
        All/KQL/LEQL and text filters."""
        syntax = self.query_syntax_filter_var.get()
        rows = self.db.list_query_templates(syntax=None if syntax == "all" else syntax)
        rows.sort(key=lambda r: (r["syntax"] != "kql", r["id"]))
        found = queries_for_entity(rows, entity.type, entity.value)
        needle = self.query_text_filter_var.get().strip().lower()
        if needle:
            found = [f for f in found if needle in f[0]["label"].lower() or needle in f[1].lower()]
        return found

    def _query_render(self):
        """Redraw the value tabs and the queries for the selected one. Only
        the selected value's cards are built, which keeps this quick."""
        self._query_render_job = None
        if not hasattr(self, "query_results_frame"):
            return
        p = THEMES[self.theme_name]
        self.query_canvas.configure(background=p["bg"])
        group_types = []
        for e in self.query_entities:
            if e.type not in group_types and len(self._query_group(e.type)) > 1:
                group_types.append(e.type)
        active_group = None
        if self.query_active and self.query_active[0] == self._QUERY_ALL:
            if self.query_active[1] in group_types:
                active_group = self.query_active[1]
            else:
                self.query_active = None
        active = next((e for e in self.query_entities if self._query_key(e) == self.query_active), None)
        if active is None and active_group is None and self.query_entities:
            active = self.query_entities[-1]
            self.query_active = self._query_key(active)

        chips = self.query_chips_frame
        for child in chips.winfo_children():
            child.destroy()
        chips._items = []
        short_label = {EntityType.IP: "IP", EntityType.EMAIL: "Email", EntityType.HASH: "Hash"}
        for etype in group_types:
            btn = ttk.Button(chips, text=f"All {len(self._query_group(etype))} {self._QUERY_PLURALS.get(etype, 'values')}",
                             style="ChipOn.TButton" if etype == active_group else "Chip.TButton",
                             command=lambda t=etype: self._query_select_group(t))
            chips.add(btn, padx=(0, 6), pady=(0, 4))
        for ent in self.query_entities:
            on = ent is active
            tab = ttk.Frame(chips)
            chips.add(tab, padx=(0, 6), pady=(0, 4))
            shown = ent.value if len(ent.value) <= 30 else ent.value[:27] + "..."
            ttk.Button(tab, text=f"{short_label.get(ent.type, ent.label)}: {shown}",
                       style="ChipOn.TButton" if on else "Chip.TButton",
                       command=lambda e=ent: self._query_select(e)).pack(side=tk.LEFT)
            ttk.Button(tab, text="\u2715", width=2, style="Chip.TButton",
                       command=lambda e=ent: self._query_remove_entity(e)).pack(side=tk.LEFT, padx=(1, 0))

        frame = self.query_results_frame
        for child in frame.winfo_children():
            child.destroy()
        self.query_canvas.yview_moveto(0)
        if active_group is not None:
            self._query_render_group(frame, active_group, p)
            return
        if active is None:
            ttk.Label(
                frame, style="Muted.TLabel", justify="left", wraplength=640, padding=(4, 12),
                text="No values yet. Type a user, host, IP, hash, domain or URL above and press Enter, "
                     "or right-click a value in the Workspace tab and choose Send to Query.\n\n"
                     "From Workspace adds every user, host, IP and hash from the log parsed there.",
            ).pack(anchor="w")
            self.query_status_var.set("")
            return

        found = self._query_matches(active)
        head = ttk.Frame(frame)
        head.pack(fill=tk.X, pady=(6, 2))
        ttk.Label(head, text=f"{active.label}: {active.value}", style="Section.TLabel").pack(side=tk.LEFT)
        ttk.Label(head, text=f"{len(found)} quer{'y' if len(found) == 1 else 'ies'}",
                  style="Muted.TLabel").pack(side=tk.LEFT, padx=(10, 0))
        if not found:
            ttk.Label(frame, style="Muted.TLabel", padding=(4, 2),
                      text="No queries for this kind of value with the current filter.").pack(anchor="w")
        for tmpl, filled, missing in found:
            self._query_card(frame, tmpl, filled, p, missing)
        self.query_status_var.set("Review each query before running it.")

    def _query_render_group(self, frame, etype, p):
        group = self._query_group(etype)
        syntax = self.query_syntax_filter_var.get()
        rows = self.db.list_query_templates(syntax=None if syntax == "all" else syntax)
        rows.sort(key=lambda r: (r["syntax"] != "kql", r["id"]))
        found = queries_for_entities(rows, etype, [e.value for e in group])
        needle = self.query_text_filter_var.get().strip().lower()
        if needle:
            found = [f for f in found if needle in f[0]["label"].lower() or needle in f[1].lower()]
        head = ttk.Frame(frame)
        head.pack(fill=tk.X, pady=(6, 2))
        ttk.Label(head, text=f"All {len(group)} {self._QUERY_PLURALS.get(etype, 'values')}",
                  style="Section.TLabel").pack(side=tk.LEFT)
        ttk.Label(head, text=f"{len(found)} quer{'y' if len(found) == 1 else 'ies'}",
                  style="Muted.TLabel").pack(side=tk.LEFT, padx=(10, 0))
        values = ", ".join(e.value for e in group)
        ttk.Label(frame, style="Muted.TLabel", wraplength=900, justify="left", padding=(4, 0, 4, 2),
                  text=("Each query below checks all of these at once: " + values)[:600]).pack(anchor="w")
        if not found:
            ttk.Label(frame, style="Muted.TLabel", padding=(4, 2),
                      text="No queries for this kind of value with the current filter.").pack(anchor="w")
        for tmpl, filled, missing in found:
            self._query_card(frame, tmpl, filled, p, missing)
        self.query_status_var.set("Review each query before running it.")

    def _query_card(self, parent, tmpl, filled, p, missing=()):
        card = ttk.Frame(parent, padding=(0, 4, 0, 2))
        card.pack(fill=tk.X)
        top = ttk.Frame(card)
        top.pack(fill=tk.X)
        ttk.Label(top, text="KQL" if tmpl["syntax"] == "kql" else "LEQL", width=5,
                  style="Info.TLabel").pack(side=tk.LEFT)
        ttk.Label(top, text=tmpl["label"]).pack(side=tk.LEFT)
        ttk.Button(top, text="Copy", command=lambda: self._query_copy(tmpl["label"], filled)).pack(side=tk.RIGHT)
        if missing:
            ttk.Label(top, text="needs " + ", ".join(missing) + " - fill in by hand",
                      style="Muted.TLabel").pack(side=tk.LEFT, padx=(10, 0))
        # Start at about the right height (wrapped lines at the current
        # width) so the box rarely needs resizing after it's drawn.
        font = (MONO_FAMILY, max(FONT_SIZE_MIN, self.font_size - 1))
        if getattr(self, "_query_char_px", (None,))[0] != font:
            self._query_char_px = (font, max(1, tkfont.Font(font=font).measure("0")))
        per_line = max(20, (self.query_canvas.winfo_width() - 40) // self._query_char_px[1])
        est = sum(max(1, -(-len(line) // per_line)) for line in filled.split("\n"))
        txt = tk.Text(card, wrap="word", height=max(1, min(14, est)), borderwidth=0, padx=6, pady=4,
                      font=font,
                      background=p["text_bg"], foreground=p["text_fg"], selectbackground=p["select_bg"],
                      selectforeground=p["fg"], highlightthickness=1, highlightbackground=p["border"],
                      relief="flat", cursor="xterm")
        txt.insert("1.0", filled)
        # Placeholders this value couldn't fill: same yellow marker as
        # unresolved tags in the ticket output box.
        txt.tag_configure("unfilled", background="#f5d90a", foreground="#000000")
        for token in missing:
            start = "1.0"
            while True:
                start = txt.search(token, start, stopindex="end")
                if not start:
                    break
                end = f"{start}+{len(token)}c"
                txt.tag_add("unfilled", start, end)
                start = end
        txt.configure(state="disabled")     # read-only, but still selectable
        txt.pack(fill=tk.X, pady=(2, 0))
        txt.bind("<Configure>", lambda e, t=txt: self._query_fit_height(t))
        txt.bind("<Double-Button-1>", lambda e: (self._query_copy(tmpl["label"], filled), "break")[1])

    @staticmethod
    def _query_fit_height(txt):
        try:
            lines = txt.count("1.0", "end", "displaylines")
        except tk.TclError:
            return
        n = (lines[0] if isinstance(lines, tuple) else lines) or 1
        n = max(1, min(14, n))
        if int(txt.cget("height")) != n:
            txt.configure(height=n)

    def _query_copy(self, label, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.query_status_var.set(f"Copied: {label}")

    def _refresh_query_profile_choices(self):
        """Populate the query-template edit form's Profile dropdown with
        every real profile (by label) plus the generic/any-profile
        choice, and keep a label<->id mapping in both directions."""
        labels = [self.QUERY_GENERIC_PROFILE_LABEL]
        self._query_profile_label_to_id = {self.QUERY_GENERIC_PROFILE_LABEL: ""}
        self._query_profile_id_to_label = {"": self.QUERY_GENERIC_PROFILE_LABEL}
        if self.mapper is not None:
            for profile in self.mapper.config.get("profiles", []):
                labels.append(profile["label"])
                self._query_profile_label_to_id[profile["label"]] = profile["id"]
                self._query_profile_id_to_label[profile["id"]] = profile["label"]
        if hasattr(self, "tmpl_profile_combo"):
            self.tmpl_profile_combo["values"] = labels
            if self.tmpl_profile_var.get() not in labels:
                self.tmpl_profile_var.set(self.QUERY_GENERIC_PROFILE_LABEL)

    # ---- Ask AI tab ----
    # Three-stage flow, deliberately: (1) pick what context to include and
    # what to ask, (2) "Build Request" assembles everything - already run
    # through sanitize_text() - into one editable text box so the analyst
    # sees and can tweak exactly what will be sent before anything leaves
    # the machine, (3) "Send to AI" sends literally whatever is currently in
    # that box. Nothing is ever sent that wasn't visible first.
    #
    # Follow-ups continue the same conversation: the provider APIs are
    # stateless, so AlertForge keeps the history (self._ask_ai_history) and
    # re-sends it with each new message. The history only ever holds what
    # was actually sent and what came back - i.e. sanitized text - and is
    # reset automatically when a different incident is loaded.

    ASK_AI_REQUEST_PLACEHOLDER = "Click \"Build Request\" above to assemble the sanitized request here."
    ASK_AI_RESPONSE_PLACEHOLDER = "The conversation will appear here after you send a request."
    ASK_AI_PART_WHOLE = "Whole response"
    ASK_AI_PART_VERDICT = "Verdict + Evidence"
    ASK_AI_PART_NEXT = "Next steps"

    def _build_ask_ai_tab(self):
        form = ttk.Frame(self.ask_ai_tab, padding=(8, 8))
        form.pack(fill=tk.X)
        form.columnconfigure(0, weight=1)

        self.ask_ai_provider_status_var = tk.StringVar(value="")
        ttk.Label(form, textvariable=self.ask_ai_provider_status_var, style="Muted.TLabel", justify="left").grid(
            row=0, column=0, sticky="w", pady=(0, 10)
        )

        ctx_header = ttk.Frame(form)
        ctx_header.grid(row=1, column=0, sticky="w")
        ttk.Label(ctx_header, text="Context", style="Section.TLabel").pack(side=tk.LEFT)
        self._info_icon(
            ctx_header, "Everything checked here is sanitized before it's added to the request. "
            "Nothing is sent until you click Send to AI.",
        ).pack(side=tk.LEFT, padx=(6, 0))

        self.ask_ai_include_incident_var = tk.BooleanVar(value=True)
        self.ask_ai_incident_label_var = tk.StringVar(value="")
        self.ask_ai_incident_check = ttk.Checkbutton(
            form, variable=self.ask_ai_include_incident_var, textvariable=self.ask_ai_incident_label_var,
        )
        self.ask_ai_incident_check.grid(row=2, column=0, sticky="w", pady=(6, 0))

        self.ask_ai_include_fields_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            form, text="Parsed alert fields (from the Workspace tab)", variable=self.ask_ai_include_fields_var,
        ).grid(row=3, column=0, sticky="w", pady=(6, 0))

        self.ask_ai_include_investigate_var = tk.BooleanVar(value=False)
        self.ask_ai_investigate_label_var = tk.StringVar(value="")
        self.ask_ai_investigate_check = ttk.Checkbutton(
            form, variable=self.ask_ai_include_investigate_var, textvariable=self.ask_ai_investigate_label_var,
        )
        self.ask_ai_investigate_check.grid(row=4, column=0, sticky="w", pady=(6, 0))

        template_row = ttk.Frame(form)
        template_row.grid(row=5, column=0, sticky="ew", pady=(14, 4))
        ttk.Label(template_row, text="Question", style="Section.TLabel").pack(side=tk.LEFT)
        self._info_icon(
            template_row, "Type a question or instruction, or start from a template (AI prompts are "
            "edited in the Templates tab). Follow-up questions go here too and continue the same conversation.",
        ).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Label(template_row, text="Template:").pack(side=tk.LEFT, padx=(16, 0))
        self.ask_ai_template_var = tk.StringVar(value="Custom")
        # Values come from the Templates tab's AI prompts (see
        # _ask_ai_refresh_templates) - "Custom" is always first.
        self.ask_ai_template_combo = ttk.Combobox(
            template_row, textvariable=self.ask_ai_template_var, state="readonly", values=["Custom"], width=28,
        )
        self.ask_ai_template_combo.pack(side=tk.LEFT, padx=(6, 0))
        self.ask_ai_template_combo.bind("<<ComboboxSelected>>", self._ask_ai_on_template_selected)

        self.ask_ai_question_text = tk.Text(form, height=3, wrap="word", font=(FONT_FAMILY, 10), borderwidth=0)
        self.ask_ai_question_text.grid(row=6, column=0, sticky="ew", pady=(0, 10))
        self._text_widgets.append((self.ask_ai_question_text, FONT_FAMILY, 0))

        btn_row = WrapToolbar(self.ask_ai_tab, padding=(8, 0))
        btn_row.pack(fill=tk.X)
        self.ask_ai_build_btn = ttk.Button(btn_row, text="Build Request", command=self._ask_ai_build_request, style="Accent.TButton")
        btn_row.add(self.ask_ai_build_btn, padx=0)
        self.ask_ai_send_btn = ttk.Button(btn_row, text="Send to AI", command=self._ask_ai_send, state="disabled")
        btn_row.add(self.ask_ai_send_btn, padx=6)
        self.ask_ai_new_convo_btn = ttk.Button(
            btn_row, text="New Conversation", command=self._ask_ai_new_conversation, state="disabled",
        )
        btn_row.add(self.ask_ai_new_convo_btn, padx=6)
        self.ask_ai_status_var = tk.StringVar(value="")
        btn_row.add(ttk.Label(btn_row, textvariable=self.ask_ai_status_var, style="Muted.TLabel"), padx=10)

        # Same indeterminate-progress-bar-plus-elapsed-time pattern as the
        # Investigate tab, for the same reason: no provider here exposes
        # real progress mid-request, just a yes/no "still waiting."
        self.ask_ai_progress_frame = ttk.Frame(self.ask_ai_tab, padding=(8, 4))
        self.ask_ai_progress_bar = ttk.Progressbar(self.ask_ai_progress_frame, mode="indeterminate", length=220)
        self.ask_ai_progress_bar.pack(side=tk.LEFT)
        self.ask_ai_elapsed_var = tk.StringVar(value="")
        ttk.Label(self.ask_ai_progress_frame, textvariable=self.ask_ai_elapsed_var, style="Muted.TLabel").pack(
            side=tk.LEFT, padx=(8, 0)
        )
        self._ask_ai_start_time = None
        self._ask_ai_tick_after_id = None

        self.ask_ai_separator = ttk.Separator(self.ask_ai_tab, orient="horizontal")
        self.ask_ai_separator.pack(fill=tk.X, pady=(8, 0))

        request_frame = ttk.Frame(self.ask_ai_tab, padding=(8, 8))
        request_frame.pack(fill=tk.BOTH, expand=True)
        self._section_header(
            request_frame, "Request Preview",
            info="This is exactly what will be sent, already sanitized. You can edit it before clicking Send to AI.",
        )
        self.ask_ai_request_text = tk.Text(request_frame, wrap="word", font=(FONT_FAMILY, 10), height=6, borderwidth=0)
        self.ask_ai_request_text.pack(fill=tk.BOTH, expand=True, pady=(0, 4))
        self.ask_ai_request_text.insert(tk.END, self.ASK_AI_REQUEST_PLACEHOLDER)
        self._text_widgets.append((self.ask_ai_request_text, FONT_FAMILY, 0))

        ttk.Separator(self.ask_ai_tab, orient="horizontal").pack(fill=tk.X)

        response_frame = ttk.Frame(self.ask_ai_tab, padding=(8, 8))
        response_frame.pack(fill=tk.BOTH, expand=True)
        header_row = ttk.Frame(response_frame)
        header_row.pack(fill=tk.X)
        ttk.Label(header_row, text="Conversation", style="Section.TLabel").pack(side=tk.LEFT)
        self.ask_ai_convo_var = tk.StringVar(value="")
        ttk.Label(header_row, textvariable=self.ask_ai_convo_var, style="Muted.TLabel").pack(side=tk.LEFT, padx=(10, 0))
        self.ask_ai_response_text = tk.Text(response_frame, wrap="word", font=(FONT_FAMILY, 10), height=8, borderwidth=0)
        self.ask_ai_response_text.pack(fill=tk.BOTH, expand=True, pady=(4, 6))
        self.ask_ai_response_text.insert(tk.END, self.ASK_AI_RESPONSE_PLACEHOLDER)
        self.ask_ai_response_text.configure(state="disabled")
        self._text_widgets.append((self.ask_ai_response_text, FONT_FAMILY, 0))

        # Write-back: acts on the most recent AI response. Everything is
        # appended, never overwritten.
        # Packed to the bottom BEFORE the response box (pack allocates space
        # in packing order): the box has a requested height of its own, so
        # when the window is short it was taking everything and pushing
        # these buttons off the bottom. Now the buttons are guaranteed
        # their space and the box shrinks to fit what's left.
        # Grid instead of a wrapping row: "Insert: [part]" on top, then four
        # equal-width action buttons, so nothing wraps raggedly.
        response_btn_row = ttk.Frame(response_frame)
        response_btn_row.pack(fill=tk.X, side=tk.BOTTOM, before=self.ask_ai_response_text)
        part_row = ttk.Frame(response_btn_row)
        part_row.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(part_row, text="Insert:").pack(side=tk.LEFT)
        self.ask_ai_insert_part_var = tk.StringVar(value=self.ASK_AI_PART_WHOLE)
        self.ask_ai_insert_part_combo = ttk.Combobox(
            part_row, textvariable=self.ask_ai_insert_part_var, state="readonly",
            values=[self.ASK_AI_PART_WHOLE], width=20,
        )
        self.ask_ai_insert_part_combo.pack(side=tk.LEFT, padx=(6, 0))
        insert_btns, _ = self._button_grid(response_btn_row, [
            ("Insert into Analysis", self._ask_ai_insert_into_analysis),
            ("Insert into Output", self._ask_ai_insert_into_output),
            ("Save as Note", self._ask_ai_save_as_note),
            ("Copy", self._ask_ai_copy_response),
        ])
        insert_btns.pack(fill=tk.X)

        self._ask_ai_history = []  # [{"role": "user"|"assistant", "content": str}, ...] - what was actually sent/received
        self._ask_ai_included = set()  # context sources already in the history ("incident", "fields", "investigate")
        self._ask_ai_pending_included = set()
        self._ask_ai_pending_question = ""
        self._ask_ai_transcript = []  # [(sanitized question, response), ...] for display
        self._ask_ai_last_response = ""
        self._ask_ai_last_question = ""
        self._ask_ai_conv_incident_id = None
        self._ask_ai_sending = False

        self._ask_ai_refresh_templates()
        self._ask_ai_refresh_provider_status()
        self._ask_ai_refresh_context_availability()

    def _ask_ai_refresh_provider_status(self):
        provider = self.app_settings.get("ai_provider", "none")
        if provider == "none":
            self.ask_ai_provider_status_var.set(
                "No AI provider configured. Open Settings > AI to choose one (Anthropic, OpenAI, or a local model)."
            )
            self.ask_ai_build_btn.config(state="disabled")
        else:
            label = ai_providers.PROVIDER_LABELS.get(provider, provider)
            self.ask_ai_provider_status_var.set(f"Provider: {label} (change in Settings > AI)")
            self.ask_ai_build_btn.config(state="normal")

    def _ask_ai_refresh_context_availability(self):
        if self.current_incident_id and self.current_incident_title:
            self.ask_ai_incident_label_var.set(f"Current incident logs & analysis: \"{self.current_incident_title}\"")
        else:
            self.ask_ai_incident_label_var.set("Current incident logs & analysis: (unsaved workspace)")
        if self._last_investigate_summary:
            meta, _ = self._last_investigate_summary
            self.ask_ai_investigate_label_var.set(f"Last Investigate summary: {meta}")
            self.ask_ai_investigate_check.config(state="normal")
        else:
            self.ask_ai_investigate_label_var.set("Last Investigate summary: (run a search on the Investigate tab first)")
            self.ask_ai_include_investigate_var.set(False)
            self.ask_ai_investigate_check.config(state="disabled")

    def _ask_ai_refresh_templates(self):
        """Reload the prompt picker from the AI prompts saved in the
        Templates tab (called at startup and whenever templates change).
        If the prompt that was picked no longer exists - deleted or
        renamed - fall back to Custom rather than leaving a stale name."""
        prompts = self.db.list_ai_prompts()
        self._ask_ai_prompts_by_name = {p["name"]: p for p in prompts}
        names = ["Custom"] + [p["name"] for p in prompts]
        self.ask_ai_template_combo["values"] = names
        if self.ask_ai_template_var.get() not in names:
            self.ask_ai_template_var.set("Custom")

    def _ask_ai_on_template_selected(self, event=None):
        prompt = self._ask_ai_prompts_by_name.get(self.ask_ai_template_var.get())
        self.ask_ai_question_text.delete("1.0", tk.END)
        self.ask_ai_question_text.insert(tk.END, prompt["body"] if prompt else "")

    def _ask_ai_set_text(self, widget, text, read_only=False):
        widget.configure(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, text)
        if read_only:
            widget.configure(state="disabled")

    def _ask_ai_build_request(self):
        if self._ask_ai_sending:
            return
        question = self.ask_ai_question_text.get("1.0", "end-1c").strip()
        if not question:
            messagebox.showwarning("Missing Question", "Enter a question or instruction (or pick a template) first.")
            return

        first_turn = not self._ask_ai_history
        # The question/instruction box is free text an analyst might paste
        # real values into without thinking (e.g. "is 10.0.0.5 normal for
        # jdoe@company.com?") - sanitized the same as every other section
        # so the "nothing skips sanitization" guarantee is actually true,
        # not just true for the checkbox-driven context below it.
        sanitized_question, _counts, _spans = sanitize_text(question)

        sections = []
        if first_turn:
            # Wording is editable in the Templates tab (AI Instruction
            # entries); the detected log type is always added by code.
            header = self.db.get_ai_text("ai_header")
            if self.last_profile_label:
                header += f" The log type was identified as: {self.last_profile_label}."
            prompt = self._ask_ai_prompts_by_name.get(self.ask_ai_template_var.get())
            if prompt and prompt["structured"]:
                header += " " + self.db.get_ai_text("ai_structure")
            sections.append(header)
        sections.append(sanitized_question)

        # On a follow-up, only context sources that weren't already part of
        # this conversation are added - the earlier ones are already in the
        # history being re-sent, so repeating them would just cost tokens.
        pending = set()

        def wanted(key, var):
            return var.get() and (first_turn or key not in self._ask_ai_included)

        if wanted("incident", self.ask_ai_include_incident_var):
            raw_logs = self._ws_all_logs_text().strip()
            analysis = self.analysis_text.get("1.0", "end-1c").strip()
            block = "\n\n".join(p for p in [raw_logs, analysis] if p)
            if block:
                sanitized, _counts, _spans = sanitize_text(block)
                sections.append("--- Incident logs & analysis (sanitized) ---\n" + sanitized)
                pending.add("incident")

        if wanted("fields", self.ask_ai_include_fields_var):
            self._ws_store_active()
            field_lines = []
            for n, log in enumerate(self.ws_logs, 1):
                lines = [f"{k}: {v}" for k, v in log["extracted"].items() if v]
                if lines and len(self.ws_logs) > 1:
                    field_lines.append(f"[Log {n}" + (f" - {log['profile']}" if log["profile"] else "") + "]")
                field_lines += lines
            if field_lines:
                sanitized, _counts, _spans = sanitize_text("\n".join(field_lines))
                sections.append("--- Parsed alert fields (sanitized) ---\n" + sanitized)
                pending.add("fields")

        if wanted("investigate", self.ask_ai_include_investigate_var) and self._last_investigate_summary:
            meta, summary_text = self._last_investigate_summary
            sanitized, _counts, _spans = sanitize_text(summary_text)
            sections.append(
                f"--- Investigate tab Executive Summary for {meta} (sanitized) ---\n" + sanitized
            )
            pending.add("investigate")

        self._ask_ai_pending_included = pending
        self._ask_ai_pending_question = sanitized_question
        self._ask_ai_set_text(self.ask_ai_request_text, "\n\n".join(sections))
        self.ask_ai_send_btn.config(state="normal")
        self.ask_ai_status_var.set("Request built - review above, then Send to AI.")

    def _ask_ai_tick(self):
        if self._ask_ai_start_time is None:
            return
        elapsed = int(time.monotonic() - self._ask_ai_start_time)
        mins, secs = divmod(elapsed, 60)
        self.ask_ai_elapsed_var.set(f"{mins}m {secs:02d}s elapsed")
        self._ask_ai_tick_after_id = self.after(1000, self._ask_ai_tick)

    def _ask_ai_send(self):
        if self._ask_ai_sending:
            return
        request_text = self.ask_ai_request_text.get("1.0", "end-1c").strip()
        if not request_text or request_text == self.ASK_AI_REQUEST_PLACEHOLDER:
            messagebox.showwarning("Nothing to Send", "Build a request first.")
            return
        provider = self.app_settings.get("ai_provider", "none")
        if provider == "none":
            messagebox.showwarning("No Provider Configured", "Open Settings > AI and choose a provider first.")
            return

        # The conversation so far (already-sanitized text only) plus this
        # new message, exactly as shown in the preview box.
        messages = list(self._ask_ai_history) + [{"role": "user", "content": request_text}]
        question = self._ask_ai_pending_question or request_text.splitlines()[0]
        included = set(self._ask_ai_pending_included)

        self._ask_ai_sending = True
        self.ask_ai_build_btn.config(state="disabled")
        self.ask_ai_send_btn.config(state="disabled")
        self.ask_ai_new_convo_btn.config(state="disabled")
        self.ask_ai_status_var.set("Waiting on the AI provider...")
        self.ask_ai_progress_frame.pack(fill=tk.X, before=self.ask_ai_separator)
        self.ask_ai_progress_bar.start(15)
        self._ask_ai_start_time = time.monotonic()
        self._ask_ai_tick()

        kwargs = dict(
            api_key=self._get_api_key(provider) if provider in self.AI_KEY_PROVIDERS else None,
            model=self.app_settings.get(f"ai_{provider}_model"),
            base_url=self.app_settings.get("ai_ollama_base_url") if provider == "ollama" else None,
        )

        def worker():
            try:
                response = ai_providers.generate(provider, messages, **kwargs)
                self.after(0, lambda: self._ask_ai_on_done(response, None, request_text, question, included))
            except Exception as e:
                self.after(0, lambda err=e: self._ask_ai_on_done(None, err, request_text, question, included))

        threading.Thread(target=worker, daemon=True).start()

    def _ask_ai_on_done(self, response, error, request_text, question, included):
        self._ask_ai_sending = False
        self._ask_ai_refresh_provider_status()  # restores Build's enabled/disabled state
        self.ask_ai_status_var.set("")
        self.ask_ai_progress_bar.stop()
        self.ask_ai_progress_frame.pack_forget()
        if self._ask_ai_tick_after_id is not None:
            self.after_cancel(self._ask_ai_tick_after_id)
            self._ask_ai_tick_after_id = None
        self._ask_ai_start_time = None
        if error is not None:
            # Nothing was added to the history, so the request is still
            # exactly as built - leave Send enabled to retry.
            self.ask_ai_send_btn.config(state="normal")
            self.ask_ai_new_convo_btn.config(state="normal" if self._ask_ai_history else "disabled")
            messagebox.showerror("AI Request Failed", str(error))
            return

        self._ask_ai_history.append({"role": "user", "content": request_text})
        self._ask_ai_history.append({"role": "assistant", "content": response})
        self._ask_ai_included |= included
        self._ask_ai_transcript.append((question, response))
        self._ask_ai_last_response = response
        self._ask_ai_last_question = question
        self._ask_ai_conv_incident_id = self.current_incident_id

        self._ask_ai_set_text(self.ask_ai_response_text, self._ask_ai_transcript_text(), read_only=True)
        self.ask_ai_response_text.see(tk.END)
        self._ask_ai_refresh_insert_options()
        self._ask_ai_refresh_convo_label()

        # Ready for a follow-up: clear the sent request and the question
        # box so the next Build Request only contains the new message.
        self._ask_ai_set_text(self.ask_ai_request_text, self.ASK_AI_REQUEST_PLACEHOLDER)
        self.ask_ai_question_text.delete("1.0", tk.END)
        self.ask_ai_template_var.set("Custom")
        self.ask_ai_send_btn.config(state="disabled")
        self.ask_ai_new_convo_btn.config(state="normal")
        self.ask_ai_build_btn.config(text="Build Follow-up")
        self.ask_ai_status_var.set("Type a follow-up above, or use the Insert buttons below the conversation.")

    def _ask_ai_transcript_text(self):
        divider = "\n\n" + "-" * 40 + "\n\n"
        return divider.join(f"You:\n{q}\n\nAI:\n{r}" for q, r in self._ask_ai_transcript)

    def _ask_ai_refresh_convo_label(self):
        if not self._ask_ai_history:
            self.ask_ai_convo_var.set("")
            return
        chars = sum(len(m["content"]) for m in self._ask_ai_history)
        self.ask_ai_convo_var.set(
            f"{len(self._ask_ai_history)} messages, ~{chars // 4:,} tokens re-sent with each follow-up"
        )

    def _ask_ai_refresh_insert_options(self):
        sections = parse_ai_sections(self._ask_ai_last_response)
        values = [self.ASK_AI_PART_WHOLE]
        if "VERDICT" in sections or "EVIDENCE" in sections:
            values.append(self.ASK_AI_PART_VERDICT)
        if "NEXT STEPS" in sections:
            values.append(self.ASK_AI_PART_NEXT)
        self.ask_ai_insert_part_combo["values"] = values
        self.ask_ai_insert_part_var.set(self.ASK_AI_PART_WHOLE)

    def _ask_ai_reset_conversation(self):
        """Clear the conversation and return the tab to its first-turn
        state. A no-op while a request is in flight (the reply would
        otherwise land in a conversation that no longer exists)."""
        if self._ask_ai_sending:
            return
        self._ask_ai_history = []
        self._ask_ai_included = set()
        self._ask_ai_pending_included = set()
        self._ask_ai_pending_question = ""
        self._ask_ai_transcript = []
        self._ask_ai_last_response = ""
        self._ask_ai_last_question = ""
        self._ask_ai_conv_incident_id = self.current_incident_id
        self._ask_ai_set_text(self.ask_ai_response_text, self.ASK_AI_RESPONSE_PLACEHOLDER, read_only=True)
        self._ask_ai_set_text(self.ask_ai_request_text, self.ASK_AI_REQUEST_PLACEHOLDER)
        self.ask_ai_send_btn.config(state="disabled")
        self.ask_ai_new_convo_btn.config(state="disabled")
        self.ask_ai_build_btn.config(text="Build Request")
        self.ask_ai_status_var.set("")
        self._ask_ai_refresh_insert_options()
        self._ask_ai_refresh_convo_label()

    def _ask_ai_new_conversation(self):
        if self._ask_ai_history and not messagebox.askyesno(
            "New Conversation", "Clear the current conversation and start over? (Anything you already inserted stays.)",
        ):
            return
        self._ask_ai_reset_conversation()

    def _ask_ai_check_incident_changed(self):
        """Called on entering the tab: a conversation belongs to one
        incident, so loading a different one starts fresh instead of
        carrying the previous case's history into it. Saving the working
        (previously unsaved) incident gives it an id but is still the
        same case, so that one is not treated as a change."""
        if not self._ask_ai_history:
            self._ask_ai_conv_incident_id = self.current_incident_id
            return
        conv_id = self._ask_ai_conv_incident_id
        cur = self.current_incident_id
        if conv_id is None and cur is not None:
            self._ask_ai_conv_incident_id = cur
        elif cur != conv_id:
            self._ask_ai_reset_conversation()
            self.ask_ai_status_var.set("Conversation reset - a different incident is loaded.")

    def _ask_ai_text_to_insert(self):
        """The part of the latest response chosen in the Insert dropdown,
        or None (with a message) if there's no response yet."""
        response = self._ask_ai_last_response
        if not response:
            messagebox.showinfo("Nothing to Insert", "Send a request first - there's no AI response yet.")
            return None
        choice = self.ask_ai_insert_part_var.get()
        sections = parse_ai_sections(response)
        titles = {"VERDICT": "Verdict", "CONFIDENCE": "Confidence", "EVIDENCE": "Evidence", "GAPS": "Gaps", "NEXT STEPS": "Next steps"}
        wanted = ()
        if choice == self.ASK_AI_PART_VERDICT:
            wanted = ("VERDICT", "EVIDENCE")
        elif choice == self.ASK_AI_PART_NEXT:
            wanted = ("NEXT STEPS",)
        parts = []
        for name in wanted:
            if name in sections:
                body = sections[name]
                parts.append(f"{titles[name]}:\n{body}" if "\n" in body else f"{titles[name]}: {body}")
        return "\n\n".join(parts) if parts else response

    def _ask_ai_tag_redacted(self, widget, start_index, inserted_text):
        """Highlight (orange) every REDACTED placeholder in text just
        inserted at `start_index`. The AI only ever saw sanitized text, so
        its answer can say REDACTED where a real user/IP/host belongs -
        and since every redaction is the identical word, there's no
        reliable way to know which real value each one stood for. Flagging
        them is the honest alternative to guessing. Returns the count."""
        count = 0
        for m in re.finditer(r"REDACTED", inserted_text):
            widget.tag_add("ai_redacted", f"{start_index}+{m.start()}c", f"{start_index}+{m.end()}c")
            count += 1
        return count

    def _ask_ai_report_insert(self, destination, count):
        msg = f"Inserted into {destination}."
        if count:
            msg += f" {count} REDACTED placeholder(s) highlighted in orange - replace with the real value(s)."
        self.ask_ai_status_var.set(msg)

    def _ask_ai_insert_into_analysis(self):
        text = self._ask_ai_text_to_insert()
        if text is None:
            return
        block = "--- AI-assisted draft ---\n" + text
        existing = self.analysis_text.get("1.0", "end-1c")
        prefix = "\n\n" if existing.strip() else ""
        start = self.analysis_text.index("end-1c")
        self.analysis_text.insert("end-1c", prefix + block)
        count = self._ask_ai_tag_redacted(self.analysis_text, start, prefix + block)
        self.analysis_text.see(tk.END)
        self._ask_ai_report_insert("Analysis", count)

    def _ask_ai_insert_into_output(self):
        text = self._ask_ai_text_to_insert()
        if text is None:
            return
        # No "AI-assisted" label here: the Output box is the ticket
        # write-up itself, which gets copied out as-is.
        existing = self.output_text.get("1.0", "end-1c")
        prefix = "\n" if existing.strip() else ""
        start = self.output_text.index("end-1c")
        self.output_text.insert("end-1c", prefix + text + "\n")
        count = self._ask_ai_tag_redacted(self.output_text, start, prefix + text)
        self.output_text.see(tk.END)
        self._ask_ai_report_insert("Output", count)

    def _ask_ai_save_as_note(self):
        text = self._ask_ai_text_to_insert()
        if text is None:
            return
        incident = self.current_incident_title if self.current_incident_id else "Unsaved incident"
        question = " ".join(self._ask_ai_last_question.split())
        if len(question) > 50:
            question = question[:47] + "..."
        title = f"AI: {incident} - {question}"
        self.db.add_note(title, text)
        self._refresh_notes_list()
        self.ask_ai_status_var.set(f"Saved to the Notes tab as \"{title}\".")

    def _ask_ai_copy_response(self):
        if not self._ask_ai_last_response:
            return
        self.clipboard_clear()
        self.clipboard_append(self._ask_ai_last_response)

    # ---- Incidents tab ----

    def _build_incidents_tab(self):
        top = WrapToolbar(self.incidents_tab, padding=(8, 8))
        top.pack(fill=tk.X)
        top.add(ttk.Label(top, text="Search:"), padx=0)
        self.incident_search_var = tk.StringVar()
        entry = ttk.Entry(top, textvariable=self.incident_search_var, width=30)
        top.add(entry, padx=4)
        entry.bind("<Return>", lambda e: self._refresh_incident_list())
        top.add(ttk.Button(top, text="Search", command=self._refresh_incident_list), padx=3)
        top.add(ttk.Button(top, text="Refresh", command=lambda: (self.incident_search_var.set(""), self._refresh_incident_list())), padx=3)

        top.add(ttk.Label(top, text="Status:"), padx=(20, 0))
        self.incident_status_filter_var = tk.StringVar(value="All")
        status_filter_combo = ttk.Combobox(
            top, textvariable=self.incident_status_filter_var,
            values=["All"] + INCIDENT_STATUSES, state="readonly", width=14,
        )
        status_filter_combo.bind("<<ComboboxSelected>>", lambda e: self._refresh_incident_list())
        top.add(status_filter_combo, padx=4)

        # Actions on the selected row(s) live under the list, the same way
        # list actions sit under the list on the Templates and Notes tabs.
        actions = ttk.Frame(self.incidents_tab, padding=(8, 0, 8, 8))
        actions.pack(fill=tk.X, side=tk.BOTTOM)
        ttk.Button(actions, text="Load Selected", command=self._load_selected_incident, style="Accent.TButton").pack(side=tk.LEFT)
        ttk.Button(actions, text="Rename", command=self._rename_selected_incident).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(actions, text="Delete", command=self._delete_selected_incident).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Label(actions, text="Set status:").pack(side=tk.LEFT, padx=(20, 0))
        self.incident_status_set_var = tk.StringVar(value=INCIDENT_STATUSES[0])
        status_set_combo = ttk.Combobox(
            actions, textvariable=self.incident_status_set_var,
            values=INCIDENT_STATUSES, state="readonly", width=13,
        )
        status_set_combo.pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(actions, text="Apply", command=self._apply_status_to_selected).pack(side=tk.LEFT, padx=(6, 0))

        columns = ("title", "status", "updated_at")
        self.incidents_tree = ttk.Treeview(self.incidents_tab, columns=columns, show="headings", height=25)
        self.incidents_tree.heading("title", text="Title")
        self.incidents_tree.heading("status", text="Status")
        self.incidents_tree.heading("updated_at", text="Last Updated (UTC)")
        self.incidents_tree.column("title", width=320)
        self.incidents_tree.column("status", width=110, stretch=False)
        self.incidents_tree.column("updated_at", width=170, stretch=False)
        self.incidents_tree.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))
        self.incidents_tree.bind("<Double-1>", lambda e: self._load_selected_incident())

    def _refresh_incident_list(self):
        for row in self.incidents_tree.get_children():
            self.incidents_tree.delete(row)
        search = self.incident_search_var.get().strip() or None
        status_filter = self.incident_status_filter_var.get()
        status = None if status_filter in ("All", "all") else status_filter
        for i, inc in enumerate(self.db.list_incidents(search, status)):
            self.incidents_tree.insert(
                "", tk.END, iid=str(inc["id"]),
                values=(inc["title"] or "", inc.get("status") or "Open", inc["updated_at"] or ""),
                tags=self._zebra_tags(i),
            )

    def _apply_status_to_selected(self):
        """Set the chosen status on every currently-selected incident row
        (the treeview supports multi-select, so an analyst can triage
        several incidents at once)."""
        sel = self.incidents_tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Select one or more incidents to update.")
            return
        status = self.incident_status_set_var.get()
        for iid in sel:
            self.db.update_incident_status(int(iid), status)
        self._refresh_incident_list()

    def _load_selected_incident(self):
        sel = self.incidents_tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Select an incident to load.")
            return
        incident = self.db.get_incident(int(sel[0]))
        if incident:
            self.load_incident_into_workspace(incident)

    def _rename_selected_incident(self):
        """Give a saved incident a memorable title (ticket number, short
        description, etc.) without touching its logs/analysis/output.
        If the renamed incident happens to be the one currently loaded in
        the workspace, keep the workspace in sync so a later 'Save
        Incident' doesn't overwrite the new name with an auto-title."""
        sel = self.incidents_tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Select an incident to rename.")
            return
        iid = int(sel[0])
        incident = self.db.get_incident(iid)
        if not incident:
            return
        new_title = simpledialog.askstring(
            "Rename Incident", "New title:", initialvalue=incident["title"] or "", parent=self,
        )
        if new_title is None:
            return
        new_title = new_title.strip()
        if not new_title:
            messagebox.showwarning("Empty Title", "Title can't be empty.")
            return
        self.db.rename_incident(iid, new_title)
        if self.current_incident_id == iid:
            self.current_incident_title = new_title
            self.incident_status_var.set(f"Saved: {new_title}")
        self._refresh_incident_list()

    def _delete_selected_incident(self):
        sel = self.incidents_tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Select an incident to delete.")
            return
        iid = int(sel[0])
        if messagebox.askyesno("Delete Incident", "Delete this saved incident? This cannot be undone."):
            self.db.delete_incident(iid)
            self._refresh_incident_list()

    # ---- Notes tab ----
    # A quick-reference spot for KB articles, saved queries, or anything
    # else worth keeping handy - separate from Incidents, which track
    # actual case work (logs/analysis/output tied to one alert).

    def _build_notes_tab(self):
        # Same list + editor layout as the Templates tab: search and list
        # actions sit with the list on the left, the editor on the right.
        paned = ttk.PanedWindow(self.notes_tab, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        left = ttk.Frame(paned)
        paned.add(left, weight=1)
        search_row = ttk.Frame(left)
        search_row.pack(fill=tk.X, pady=(0, 6))
        self.notes_search_var = tk.StringVar()
        entry = ttk.Entry(search_row, textvariable=self.notes_search_var, width=10)
        entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        entry.bind("<Return>", lambda e: self._run_notes_search())
        ttk.Button(search_row, text="Search", command=self._run_notes_search).pack(side=tk.LEFT, padx=(6, 0))
        self._info_icon(
            search_row, "Searches note titles and text. Clear the box and press Enter (or Search) to show every note.",
        ).pack(side=tk.LEFT, padx=(6, 0))
        list_btns, _ = self._button_grid(left, [
            ("New Note", self._new_note, "Accent.TButton"),
            ("Delete", self._delete_note),
            ("Export", self._export_notes),
            ("Import", self._import_notes),
        ], columns=2)
        list_btns.pack(side=tk.BOTTOM, fill=tk.X, pady=(6, 0))
        columns = ("title", "updated_at")
        self.notes_tree = ttk.Treeview(left, columns=columns, show="headings", height=25)
        self.notes_tree.heading("title", text="Title")
        self.notes_tree.heading("updated_at", text="Updated (UTC)")
        self.notes_tree.column("title", width=200)
        self.notes_tree.column("updated_at", width=120, stretch=False)
        self.notes_tree.pack(fill=tk.BOTH, expand=True)
        self.notes_tree.bind("<<TreeviewSelect>>", self._on_note_select)

        right = ttk.Frame(paned, padding=(8, 0, 0, 0))
        paned.add(right, weight=2)

        form = ttk.Frame(right)
        form.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(form, text="Title:").pack(side=tk.LEFT)
        self.note_title_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.note_title_var, width=20).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(8, 0))
        self._info_icon(
            form, "Notes are a quick-reference spot for KB articles, saved queries, or anything else "
            "worth keeping handy - separate from Incidents, which track actual case work. "
            "Notes save automatically when you switch tabs.",
        ).pack(side=tk.LEFT, padx=(6, 0))

        note_toolbar = ttk.Frame(right)
        note_toolbar.pack(fill=tk.X, pady=(0, 6))
        for text, style, cmd in (
            ("B", "NoteBold.TButton", self._note_toggle_bold),
            ("I", "NoteItalic.TButton", self._note_toggle_italic),
            ("U", "NoteUnderline.TButton", self._note_toggle_underline),
            ("S", "TButton", self._note_toggle_strike),
        ):
            ttk.Button(note_toolbar, text=text, width=3, style=style, command=cmd).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(note_toolbar, text="Heading", command=self._note_toggle_heading).pack(side=tk.LEFT, padx=(8, 4))
        ttk.Button(note_toolbar, text="Clear Formatting", command=self._note_clear_formatting).pack(side=tk.LEFT)
        self._info_icon(note_toolbar, "Select text, then click a button to format it.").pack(side=tk.LEFT, padx=(8, 0))

        self.note_body_text = tk.Text(right, wrap="word", undo=True, font=(FONT_FAMILY, 10), borderwidth=0)
        self.note_body_text.pack(fill=tk.BOTH, expand=True)
        self._text_widgets.append((self.note_body_text, FONT_FAMILY, 0))

        save_row = ttk.Frame(right)
        save_row.pack(fill=tk.X, pady=(6, 0), side=tk.BOTTOM, before=self.note_body_text)
        ttk.Button(save_row, text="Save Note", command=self._save_note, style="Accent.TButton").pack(side=tk.LEFT)
        ttk.Button(save_row, text="Copy Note", command=self._copy_note).pack(side=tk.LEFT, padx=6)
        self.note_status_var = tk.StringVar(value="")
        ttk.Label(save_row, textvariable=self.note_status_var, style="Muted.TLabel").pack(side=tk.LEFT, padx=10)

        self._selected_note_id = None
        self._note_loaded_title = ""
        self._note_loaded_body = ""
        self._refresh_notes_list()

    # ---- Notes tab: rich-text formatting (Bold/Italic/Underline/
    # Strikethrough/Heading toolbar) ----
    #
    # Formatting is scoped to this one tk.Text widget on purpose - every
    # other text box in the app (Analysis, Templates, Output, etc.) stays
    # plain text. A note's body is stored as a small JSON envelope of
    # (text, styles) runs in the same 'body' column notes have always
    # used, so no database schema change was needed; a note saved before
    # this feature existed is just plain text and loads back in
    # unformatted rather than erroring out (see _note_body_to_editor).

    def _configure_note_style_tags(self):
        """(Re)build the note-formatting fonts/tags at the current base
        font size, so Bold/Italic/Underline/Strikethrough/Heading track
        the app-wide A-/A+ font size control like everything else. Bold
        and italic are combined into one of four mutually-exclusive tags
        (regular/bold/italic/bold_italic) because a tk.Text tag's font
        option is one whole font spec, not independently stackable
        weight/slant knobs; underline, strikethrough, and heading don't
        touch the font family so they layer on top of whichever of those
        four is active."""
        size = self.font_size
        self._note_bold_font = tkfont.Font(family=FONT_FAMILY, size=size, weight="bold")
        self._note_italic_font = tkfont.Font(family=FONT_FAMILY, size=size, slant="italic")
        self._note_bold_italic_font = tkfont.Font(family=FONT_FAMILY, size=size, weight="bold", slant="italic")
        self._note_heading_font = tkfont.Font(family=FONT_FAMILY, size=size + 5, weight="bold")

        t = self.note_body_text
        t.tag_configure("bold", font=self._note_bold_font)
        t.tag_configure("italic", font=self._note_italic_font)
        t.tag_configure("bold_italic", font=self._note_bold_italic_font)
        t.tag_configure("underline", underline=True)
        t.tag_configure("strike", overstrike=True)
        t.tag_configure("heading", font=self._note_heading_font)
        # Search-match highlighting shares this widget too - a distinct
        # orange from the yellow "unresolved tag" and green "sanitized"
        # highlights used elsewhere, so "this is where your search term
        # is" is never confused with either of those meanings.
        t.tag_configure("search_match", background="#ffa94d", foreground="#08101f")
        # Heading should visually win when it overlaps bold/italic text,
        # and underline/strike should always show through regardless of
        # which weight/slant tag is active underneath them. search_match
        # is raised last so a highlighted match stays visible no matter
        # what formatting the text underneath it has.
        t.tag_raise("heading")
        t.tag_raise("underline")
        t.tag_raise("strike")
        t.tag_raise("search_match")

    def _configure_output_tag_style(self):
        """(Re)build the bold+yellow-highlight font/tag used to flag
        unresolved #tag / {field} / [field] placeholders in the ticket
        output box AND the Analysis box (same tag/style in both, so a tag
        typed straight into Analysis is flagged just as visibly as one
        left unresolved in Output), rebuilt at the current base size so
        it tracks the app-wide A-/A+ font size control like everything
        else. Fixed yellow/black colors (rather than theme colors) are
        used on purpose, like a real highlighter marker, so it stays
        equally visible in both Dark Mode and the light theme."""
        size = self.font_size
        self._unresolved_tag_font = tkfont.Font(family=FONT_FAMILY, size=size, weight="bold")
        for widget in (self.output_text, self.analysis_text):
            widget.tag_configure(
                "unresolved_tag", font=self._unresolved_tag_font,
                background="#f5d90a", foreground="#000000",
            )
            # Orange, distinct from the yellow above: marks REDACTED
            # placeholders that came in with AI text inserted from the Ask
            # AI tab and still need their real value filled in by hand.
            widget.tag_configure(
                "ai_redacted", font=self._unresolved_tag_font,
                background="#ffa94d", foreground="#000000",
            )
        # Lavender: what Copy Output's check found (repeated text, XXXX,
        # REDACTED...) - cleared as soon as the output is edited.
        self.output_text.tag_configure("copy_check", background="#c9b6ff", foreground="#000000")

    def _configure_sanitize_tag_style(self):
        """(Re)build the bold+green-highlight font/tag used to mark
        exactly what sanitize_text() changed in the Sanitize Logs tab's
        output box, rebuilt at the current base size so it tracks the
        app-wide A-/A+ font size control like everything else. Uses
        MONO_FAMILY (the sanitize boxes are monospace, unlike output_text)
        and a fixed green - distinct on purpose from the yellow used for
        unresolved-tag highlighting elsewhere, so "this was redacted" is
        never visually confused with "this still needs attention"."""
        size = self.font_size
        self._sanitize_tag_font = tkfont.Font(family=MONO_FAMILY, size=size, weight="bold")
        self.sanitize_output_text.tag_configure(
            "sanitize_changed", font=self._sanitize_tag_font,
            background="#8be9a8", foreground="#08101f",
        )

    def _known_tag_fields(self):
        """Field names recognized as real #tag/[field] placeholders -
        every field name defined across EVERY field-mapping profile (not
        just whichever one happens to be currently parsed), plus the
        common cross-source baseline and 'analysis'. A template is
        written once but reused across many log types, so #geoip_city,
        #process_signing_status, etc. need to be recognized as real
        placeholders as soon as they're defined in field_mappings.json -
        not only after that specific profile has just been parsed, which
        is what caused those tags to stay unhighlighted even though
        they're perfectly valid field names. Keeps the unresolved-tag
        highlighter from flagging unrelated hashtags or bracketed text
        (ticket numbers, '[redacted]', etc.), the same way
        fill_template() avoids corrupting them."""
        known = set(CANONICAL_FIELDS) | set(self.field_order) | {"analysis"}
        if self.mapper is not None:
            for profile in self.mapper.config.get("profiles", []):
                known.update(profile.get("fields", {}).keys())
        return known

    def _highlight_unresolved_tags(self, widget=None):
        """Scan `widget` (the ticket output box by default, or the
        Analysis box) for #tag / {field} / [field] placeholders that
        haven't been resolved yet and bold+highlight them in yellow, so
        it's obvious at a glance what still needs attention before this
        goes into a ticket."""
        widget = widget if widget is not None else self.output_text
        widget.tag_remove("unresolved_tag", "1.0", tk.END)
        text = widget.get("1.0", tk.END)
        for start, end in find_unresolved_tag_spans(text, self._known_tag_fields()):
            widget.tag_add("unresolved_tag", f"1.0+{start}c", f"1.0+{end}c")

    def _on_analysis_text_modified(self, event=None):
        """Bound (add="+") on the Analysis box's <<Modified>> alongside
        _on_prose_text_modified (the spell-check handler, bound first via
        _enable_spellcheck) - that handler already owns checking and
        resetting the widget's modified flag, so this one deliberately
        does NOT repeat that check: <<Modified>> only fires on a real
        content change, and by the time any add="+" handler for this
        event runs, the flag may already read False if an earlier-bound
        handler reset it first, so re-checking it here would cause this
        handler to be silently skipped. Just re-highlights unresolved
        tags unconditionally every time this fires."""
        self._highlight_unresolved_tags(self.analysis_text)

    def _on_output_modified(self, event=None):
        """Bound to <<Modified>> on the output box, which fires on any
        change to its contents - typing, pasting (any method), Undo/Redo,
        and every programmatic insert/delete this app does (inserting a
        template, Resolve #Tags, Clear Output, loading a saved incident).
        One handler here covers all of those instead of re-highlighting
        after each individually."""
        if not self.output_text.edit_modified():
            return
        self.output_text.tag_remove("copy_check", "1.0", tk.END)
        self._highlight_unresolved_tags()
        self.output_text.edit_modified(False)

    def _note_selection_range(self):
        try:
            start = self.note_body_text.index("sel.first")
            end = self.note_body_text.index("sel.last")
        except tk.TclError:
            start = end = None
        if not start or self.note_body_text.compare(start, "==", end):
            self.note_status_var.set("Select some text first, then click a formatting button.")
            return None
        return start, end

    def _note_char_weight_slant(self, index):
        tags = self.note_body_text.tag_names(index)
        bold = "bold" in tags or "bold_italic" in tags
        italic = "italic" in tags or "bold_italic" in tags
        return bold, italic

    def _note_set_weight_slant(self, start, end, bold, italic):
        for t in ("bold", "italic", "bold_italic"):
            self.note_body_text.tag_remove(t, start, end)
        if bold and italic:
            self.note_body_text.tag_add("bold_italic", start, end)
        elif bold:
            self.note_body_text.tag_add("bold", start, end)
        elif italic:
            self.note_body_text.tag_add("italic", start, end)

    def _note_toggle_weight_or_slant(self, axis):
        """axis is 'bold' or 'italic'. Standard toolbar-toggle behavior:
        if any character in the selection lacks the style, turn it on
        for the whole selection; if every character already has it, turn
        it off for the whole selection."""
        rng = self._note_selection_range()
        if not rng:
            return
        start, end = rng
        text = self.note_body_text

        idx = start
        per_char = []
        all_on = True
        while text.compare(idx, "<", end):
            bold, italic = self._note_char_weight_slant(idx)
            current = bold if axis == "bold" else italic
            if not current:
                all_on = False
            per_char.append((idx, bold, italic))
            idx = text.index(f"{idx}+1c")
        if not per_char:
            return
        new_value = not all_on

        # Apply in contiguous same-style batches rather than one tag call
        # per character, so this stays fast on longer notes.
        batch_start, batch_bold, batch_italic = per_char[0][0], per_char[0][1], per_char[0][2]
        if axis == "bold":
            batch_bold = new_value
        else:
            batch_italic = new_value
        for idx2, bold, italic in per_char[1:]:
            if axis == "bold":
                bold = new_value
            else:
                italic = new_value
            if (bold, italic) != (batch_bold, batch_italic):
                self._note_set_weight_slant(batch_start, idx2, batch_bold, batch_italic)
                batch_start, batch_bold, batch_italic = idx2, bold, italic
        self._note_set_weight_slant(batch_start, end, batch_bold, batch_italic)

    def _note_toggle_bold(self):
        self._note_toggle_weight_or_slant("bold")

    def _note_toggle_italic(self):
        self._note_toggle_weight_or_slant("italic")

    def _note_toggle_simple_tag(self, tag):
        """For independent boolean-style tags (underline, strikethrough):
        add the tag to the whole selection if any character lacks it,
        otherwise remove it from the whole selection."""
        rng = self._note_selection_range()
        if not rng:
            return
        start, end = rng
        text = self.note_body_text
        fully_tagged = True
        idx = start
        while text.compare(idx, "<", end):
            if tag not in text.tag_names(idx):
                fully_tagged = False
                break
            idx = text.index(f"{idx}+1c")
        if fully_tagged:
            text.tag_remove(tag, start, end)
        else:
            text.tag_add(tag, start, end)

    def _note_toggle_underline(self):
        self._note_toggle_simple_tag("underline")

    def _note_toggle_strike(self):
        self._note_toggle_simple_tag("strike")

    def _note_toggle_heading(self):
        """Heading is block-level - it expands the selection out to cover
        every full line it touches, same as most note-taking apps."""
        rng = self._note_selection_range()
        if not rng:
            return
        start, end = rng
        text = self.note_body_text
        line_start = text.index(f"{start} linestart")
        line_end = text.index(f"{end} lineend")
        if "heading" in text.tag_names(line_start):
            text.tag_remove("heading", line_start, line_end)
        else:
            text.tag_add("heading", line_start, line_end)

    def _note_clear_formatting(self):
        rng = self._note_selection_range()
        if not rng:
            return
        start, end = rng
        for tag in NOTE_STYLE_TAGS:
            self.note_body_text.tag_remove(tag, start, end)
        self.note_status_var.set("Formatting cleared.")

    def _note_body_from_editor(self):
        """Serialize the editor's text plus its style tags into the JSON
        envelope stored in the 'body' column - a list of (text, styles)
        runs, built from tk.Text's own dump() so tag boundaries are
        exactly what's on screen."""
        events = self.note_body_text.dump("1.0", "end-1c", tag=True, text=True)
        runs = []
        active = set()
        buf = []

        def flush():
            if buf:
                runs.append({"text": "".join(buf), "styles": sorted(active)})
                buf.clear()

        for kind, value, _index in events:
            if kind == "tagon" and value in NOTE_STYLE_TAGS:
                flush()
                active.add(value)
            elif kind == "tagoff" and value in NOTE_STYLE_TAGS:
                flush()
                active.discard(value)
            elif kind == "text":
                buf.append(value)
        flush()
        return json.dumps({"alertforge_rich_text": 1, "runs": runs})

    def _note_body_to_editor(self, raw):
        """Load a stored note body into the editor. Notes saved by this
        version carry the JSON envelope from _note_body_from_editor;
        notes saved before rich text existed are just plain text, so
        anything that isn't that envelope is inserted as plain
        unformatted text instead of erroring out."""
        self.note_body_text.delete("1.0", tk.END)
        data = None
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and "runs" in parsed:
                    data = parsed
            except json.JSONDecodeError:
                data = None
        if data is None:
            self.note_body_text.insert(tk.END, raw or "")
            return
        for run in data.get("runs", []):
            start = self.note_body_text.index("end-1c")
            self.note_body_text.insert(tk.END, run.get("text", ""))
            end = self.note_body_text.index("end-1c")
            for style in run.get("styles", []):
                if style in NOTE_STYLE_TAGS:
                    self.note_body_text.tag_add(style, start, end)

    def _refresh_notes_list(self):
        for row in self.notes_tree.get_children():
            self.notes_tree.delete(row)
        for i, n in enumerate(self.db.list_notes(self.notes_search_var.get().strip() or None)):
            self.notes_tree.insert(
                "", tk.END, iid=str(n["id"]), values=(n["title"] or "", n["updated_at"] or ""),
                tags=self._zebra_tags(i),
            )

    def _run_notes_search(self):
        """Runs when Search/Refresh is clicked or Enter is pressed in the
        Notes search box. Refreshes the filtered list as before, and also
        re-applies match highlighting to whatever note is currently open
        in the editor - so if that note's already open, the highlight
        updates immediately without having to click it again."""
        self._refresh_notes_list()
        self._highlight_note_search_matches()

    def _highlight_note_search_matches(self):
        """Highlight every occurrence of the current Notes search term
        inside the note body open in the editor, and scroll to the first
        hit. Filtering the list only tells you WHICH notes match (e.g. a
        Windows event code) - this shows exactly WHERE in the note it is
        once you open it, instead of making you re-read the whole thing."""
        t = self.note_body_text
        t.tag_remove("search_match", "1.0", tk.END)
        term = self.notes_search_var.get().strip()
        if not term:
            return
        start = "1.0"
        first_hit = None
        while True:
            pos = t.search(term, start, stopindex=tk.END, nocase=True)
            if not pos:
                break
            end = f"{pos}+{len(term)}c"
            t.tag_add("search_match", pos, end)
            if first_hit is None:
                first_hit = pos
            start = end
        if first_hit:
            t.see(first_hit)
            t.mark_set(tk.INSERT, first_hit)

    def _on_note_select(self, event):
        sel = self.notes_tree.selection()
        if not sel:
            return
        nid = int(sel[0])
        if nid == self._selected_note_id:
            return
        # Autosave whatever was open before switching to the newly
        # clicked note, so a note isn't left half-edited without an
        # explicit Save Note click.
        self._note_autosave()
        n = self.db.get_note(nid)
        if not n:
            return
        self._selected_note_id = nid
        self.note_title_var.set(n["title"])
        self._note_body_to_editor(n["body"] or "")
        self._note_loaded_title = n["title"] or ""
        self._note_loaded_body = n["body"] or ""
        self.note_status_var.set("")
        self._highlight_note_search_matches()
        self._refresh_notes_list()
        if str(nid) in self.notes_tree.get_children():
            self.notes_tree.selection_set(str(nid))

    def _new_note(self):
        self._selected_note_id = None
        self.note_title_var.set("")
        self.note_body_text.delete("1.0", tk.END)
        self.note_body_text.tag_remove("search_match", "1.0", tk.END)
        self.note_status_var.set("")
        self._note_loaded_title = ""
        self._note_loaded_body = ""

    def _note_autosave(self):
        """Silently save whatever's currently open in the Notes editor -
        called when the analyst switches to a different note or leaves
        the Notes tab, so edits aren't lost without an explicit Save Note
        click. Unlike a manual save, this stays quiet: an empty title
        means there's nothing worth saving yet, so it just does nothing
        instead of popping up the 'Missing Title' warning, and it skips
        the write entirely if nothing has actually changed since the
        note was loaded (or last saved), so switching notes back and
        forth without editing doesn't keep bumping 'Last Updated'."""
        title = self.note_title_var.get().strip()
        if not title:
            return
        body = self._note_body_from_editor()
        if title == self._note_loaded_title and body == self._note_loaded_body:
            return
        if self._selected_note_id:
            self.db.update_note(self._selected_note_id, title, body)
        elif self.note_body_text.get("1.0", "end-1c").strip():
            # Only auto-create a brand-new note if there's real body text -
            # a bare title typed in and then tabbed away from shouldn't
            # spawn an empty note.
            self._selected_note_id = self.db.add_note(title, body)
        else:
            return
        self._note_loaded_title = title
        self._note_loaded_body = body
        self.note_status_var.set(f"Autosaved '{title}'.")

    def _save_note(self):
        title = self.note_title_var.get().strip()
        if not title:
            messagebox.showwarning("Missing Title", "Enter a note title.")
            return
        body = self._note_body_from_editor()
        if self._selected_note_id:
            self.db.update_note(self._selected_note_id, title, body)
        else:
            self._selected_note_id = self.db.add_note(title, body)
        self._note_loaded_title = title
        self._note_loaded_body = body
        self._refresh_notes_list()
        self.notes_tree.selection_set(str(self._selected_note_id))
        self.note_status_var.set(f"Saved '{title}'.")

    def _delete_note(self):
        sel = self.notes_tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Select a note to delete.")
            return
        nid = int(sel[0])
        n = self.db.get_note(nid)
        if not n:
            return
        if messagebox.askyesno("Delete Note", f"Delete note '{n['title']}'? This cannot be undone."):
            self.db.delete_note(nid)
            self._new_note()
            self._refresh_notes_list()

    def _copy_note(self):
        text = self.note_body_text.get("1.0", tk.END)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.note_status_var.set("Note copied to clipboard.")

    def _export_notes(self):
        """Export the selected notes, or every note if none are selected,
        to a JSON file another analyst can import."""
        sel = self.notes_tree.selection()
        ids = [int(s) for s in sel] if sel else None
        data = self.db.export_notes(ids)
        if not data:
            messagebox.showinfo("Nothing to Export", "No notes to export.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON file", "*.json")],
            initialfile="alertforge_notes.json",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"notes": data}, f, indent=2)
        messagebox.showinfo("Exported", f"Exported {len(data)} note(s) to:\n{path}")

    def _import_notes(self):
        """Import notes from a JSON file shared by another analyst. Notes
        are matched by title - a title that already exists is skipped
        unless the analyst chooses to overwrite it."""
        path = filedialog.askopenfilename(filetypes=[("JSON file", "*.json"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            messagebox.showerror("Import Failed", f"Could not read that file:\n{e}")
            return
        notes = raw.get("notes") if isinstance(raw, dict) else raw
        if not isinstance(notes, list):
            messagebox.showerror("Import Failed", "That file doesn't look like an AlertForge notes export.")
            return

        imported, skipped = self.db.import_notes(notes)
        if skipped:
            overwrite = messagebox.askyesno(
                "Duplicate Note Titles",
                f"{len(skipped)} note(s) already exist by title and were skipped:\n"
                + ", ".join(skipped)
                + "\n\nOverwrite them with the imported versions?",
            )
            if overwrite:
                to_overwrite = [n for n in notes if isinstance(n, dict) and (n.get("title") or "").strip() in skipped]
                more_imported, _ = self.db.import_notes(to_overwrite, overwrite=True)
                imported += more_imported
                skipped = []

        self._refresh_notes_list()
        msg = f"Imported {imported} note(s)."
        if skipped:
            msg += f" Skipped {len(skipped)} duplicate(s)."
        messagebox.showinfo("Import Complete", msg)

    # ---- Sanitize Logs tab ----

    def _build_sanitize_tab(self):
        cat_row = WrapToolbar(self.sanitize_tab, padding=(8, 8))
        cat_row.pack(fill=tk.X)
        cat_row.add(ttk.Label(cat_row, text="Detect", style="Section.TLabel"), padx=(0, 2))
        cat_row.add(self._info_icon(
            cat_row,
            "Redact sensitive values from pasted logs before sharing them outside the team. "
            "Every value any checked category catches is replaced with the same plain word "
            "REDACTED (not a numbered placeholder), so nothing about the real value can be "
            "reconstructed. The summary under the output reports how many distinct values each "
            "category caught. This is heuristic/best-effort - review the output before sharing it.",
        ), padx=(2, 8))
        self.sanitize_category_vars = {}
        for cat in SANITIZE_CATEGORIES:
            var = tk.BooleanVar(value=True)
            self.sanitize_category_vars[cat] = var
            cat_row.add(ttk.Checkbutton(cat_row, text=SANITIZE_CATEGORY_LABELS[cat], variable=var), padx=6)

        paned = ttk.PanedWindow(self.sanitize_tab, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=(4, 8))

        # ---- left: paste logs to sanitize ----
        left = ttk.Frame(paned)
        paned.add(left, weight=1)
        self._section_header(left, "Paste Logs")
        self.sanitize_input_text = tk.Text(left, wrap="none", undo=True, font=(MONO_FAMILY, 10), borderwidth=0)
        self.sanitize_input_text.pack(fill=tk.BOTH, expand=True, pady=(0, 6))
        self._text_widgets.append((self.sanitize_input_text, MONO_FAMILY, 0))

        left_btn_row = WrapToolbar(left)
        left_btn_row.pack(fill=tk.X, pady=(0, 6))
        left_btn_row.add(ttk.Button(left_btn_row, text="Sanitize", command=self._do_sanitize, style="Accent.TButton"), padx=0)
        left_btn_row.add(ttk.Button(left_btn_row, text="Clear", command=lambda: self.sanitize_input_text.delete("1.0", tk.END)), padx=6)

        # ---- right: sanitized output ----
        right = ttk.Frame(paned, padding=(8, 0, 0, 0))
        paned.add(right, weight=1)
        self._section_header(right, "Sanitized Output", buttons=(
            ("Copy", self._copy_sanitized_output),
            ("Clear", lambda: self.sanitize_output_text.delete("1.0", tk.END)),
        ))
        self.sanitize_output_text = tk.Text(right, wrap="none", undo=True, font=(MONO_FAMILY, 10), borderwidth=0)
        self.sanitize_output_text.pack(fill=tk.BOTH, expand=True, pady=(0, 4))
        self._text_widgets.append((self.sanitize_output_text, MONO_FAMILY, 0))

        self.sanitize_status_var = tk.StringVar(value="Paste logs and click Sanitize.")
        ttk.Label(
            right, textvariable=self.sanitize_status_var, style="Muted.TLabel",
            wraplength=500, justify="left",
        ).pack(anchor="w", pady=(0, 4))

        ttk.Separator(self.sanitize_tab, orient="horizontal").pack(fill=tk.X, padx=8)

        # ---- custom keyword find/replace list (persisted, reusable across
        # sessions - company names, internal project codenames, etc. that
        # no generic pattern above could know about) ----
        kw_frame = ttk.Frame(self.sanitize_tab, padding=(8, 8))
        kw_frame.pack(fill=tk.X)
        self._section_header(
            kw_frame, "Custom Find / Replace",
            info="Saved keywords (company names, internal codenames, etc.) replaced with the exact text "
            "you choose. Applied before the Detect categories above, and remembered between sessions.",
        )

        kw_body = ttk.Frame(kw_frame)
        kw_body.pack(fill=tk.X)

        kw_left = ttk.Frame(kw_body)
        kw_left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        columns = ("keyword", "replacement")
        self.sanitize_keywords_tree = ttk.Treeview(kw_left, columns=columns, show="headings", height=6)
        self.sanitize_keywords_tree.heading("keyword", text="Keyword")
        self.sanitize_keywords_tree.heading("replacement", text="Replacement")
        self.sanitize_keywords_tree.column("keyword", width=220)
        self.sanitize_keywords_tree.column("replacement", width=220)
        self.sanitize_keywords_tree.pack(fill=tk.BOTH, expand=True)
        self.sanitize_keywords_tree.bind("<<TreeviewSelect>>", self._on_sanitize_keyword_select)
        # Delete/Backspace with a row selected in the list deletes it
        # directly, without having to reach for the Delete button.
        self.sanitize_keywords_tree.bind("<Delete>", lambda e: self._delete_sanitize_keyword())
        self.sanitize_keywords_tree.bind("<BackSpace>", lambda e: self._delete_sanitize_keyword())

        kw_right = ttk.Frame(kw_body, padding=(12, 0, 0, 0))
        kw_right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        form = ttk.Frame(kw_right)
        form.pack(fill=tk.X)
        form.columnconfigure(1, weight=1)
        ttk.Label(form, text="Keyword:").grid(row=0, column=0, sticky="w", pady=2)
        self.sanitize_keyword_var = tk.StringVar()
        sanitize_keyword_entry = ttk.Entry(form, textvariable=self.sanitize_keyword_var, width=16)
        sanitize_keyword_entry.grid(row=0, column=1, sticky="ew", padx=(8, 0), pady=2)
        ttk.Label(form, text="Replacement:").grid(row=1, column=0, sticky="w", pady=2)
        self.sanitize_replacement_var = tk.StringVar()
        sanitize_replacement_entry = ttk.Entry(form, textvariable=self.sanitize_replacement_var, width=16)
        sanitize_replacement_entry.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=2)
        # Pressing Enter in either field adds/saves the keyword directly,
        # so an analyst can type a keyword, Tab/click to Replacement, type
        # the replacement, and hit Enter - without needing to reach for
        # the mouse to click the Save button.
        sanitize_keyword_entry.bind("<Return>", lambda e: self._save_sanitize_keyword())
        sanitize_replacement_entry.bind("<Return>", lambda e: self._save_sanitize_keyword())

        # Plain fixed-layout row (not WrapToolbar) on purpose: this is a
        # small, never-more-than-3-button row that doesn't need reflow
        # wrapping, and packing the buttons directly guarantees all three
        # (including Delete) render immediately rather than waiting on a
        # WrapToolbar's first <Configure>/after_idle reflow pass.
        kw_btn_row, _ = self._button_grid(kw_right, [
            ("Add / Save", self._save_sanitize_keyword, "Accent.TButton"),
            ("New", self._new_sanitize_keyword),
            ("Delete", self._delete_sanitize_keyword),
        ])
        kw_btn_row.pack(fill=tk.X, pady=(8, 0))
        del_hint = ttk.Frame(kw_right)
        del_hint.pack(anchor="w", pady=(6, 0))
        ttk.Label(del_hint, text="Deleting keywords", style="Muted.TLabel").pack(side=tk.LEFT)
        self._info_icon(
            del_hint, "Select a row and press Delete or Backspace (or click Delete). You can also type "
            "the exact keyword into the Keyword field and click Delete without selecting a row.",
        ).pack(side=tk.LEFT, padx=(6, 0))

        self._selected_sanitize_keyword_id = None
        self._refresh_sanitize_keywords_list()

    def _refresh_sanitize_keywords_list(self):
        for row in self.sanitize_keywords_tree.get_children():
            self.sanitize_keywords_tree.delete(row)
        for i, kw in enumerate(self.db.list_sanitize_keywords()):
            self.sanitize_keywords_tree.insert(
                "", tk.END, iid=str(kw["id"]), values=(kw["keyword"], kw["replacement"]),
                tags=self._zebra_tags(i),
            )

    def _on_sanitize_keyword_select(self, event):
        sel = self.sanitize_keywords_tree.selection()
        if not sel:
            return
        kid = int(sel[0])
        kw = self.db.get_sanitize_keyword(kid)
        if not kw:
            return
        self._selected_sanitize_keyword_id = kid
        self.sanitize_keyword_var.set(kw["keyword"])
        self.sanitize_replacement_var.set(kw["replacement"])

    def _new_sanitize_keyword(self):
        self._selected_sanitize_keyword_id = None
        self.sanitize_keyword_var.set("")
        self.sanitize_replacement_var.set("")

    def _save_sanitize_keyword(self):
        keyword = self.sanitize_keyword_var.get().strip()
        replacement = self.sanitize_replacement_var.get().strip()
        if not keyword or not replacement:
            messagebox.showwarning("Missing Info", "Enter both a keyword and a replacement.")
            return
        if self._selected_sanitize_keyword_id:
            self.db.update_sanitize_keyword(self._selected_sanitize_keyword_id, keyword, replacement)
        else:
            self._selected_sanitize_keyword_id = self.db.add_sanitize_keyword(keyword, replacement)
        self._refresh_sanitize_keywords_list()
        self.sanitize_keywords_tree.selection_set(str(self._selected_sanitize_keyword_id))

    def _delete_sanitize_keyword(self):
        sel = self.sanitize_keywords_tree.selection()
        kid = int(sel[0]) if sel else None
        if kid is None:
            # Nothing picked in the list - fall back to whatever keyword
            # text is currently typed into the form, so "type the
            # keyword, click Delete" works without first having to click
            # its row in the list above.
            typed = self.sanitize_keyword_var.get().strip()
            if typed:
                match = next(
                    (kw for kw in self.db.list_sanitize_keywords() if kw["keyword"].lower() == typed.lower()),
                    None,
                )
                if match:
                    kid = match["id"]
        if kid is None:
            messagebox.showwarning(
                "No Selection",
                "Select a keyword from the list above (or type its exact name into the Keyword field) to delete.",
            )
            return
        kw = self.db.get_sanitize_keyword(kid)
        if not kw:
            return
        if messagebox.askyesno("Delete Keyword", f"Delete the custom replacement for '{kw['keyword']}'?"):
            self.db.delete_sanitize_keyword(kid)
            self._new_sanitize_keyword()
            self._refresh_sanitize_keywords_list()

    def _do_sanitize(self):
        text = self.sanitize_input_text.get("1.0", tk.END)
        if not text.strip():
            messagebox.showinfo("Nothing to Sanitize", "Paste some log text first.")
            return
        categories = {cat: var.get() for cat, var in self.sanitize_category_vars.items()}
        keyword_pairs = [(kw["keyword"], kw["replacement"]) for kw in self.db.list_sanitize_keywords()]
        sanitized, counts, spans = sanitize_text(text, categories=categories, keyword_pairs=keyword_pairs)
        self.sanitize_output_text.delete("1.0", tk.END)
        self.sanitize_output_text.insert("1.0", sanitized)
        self.sanitize_output_text.tag_remove("sanitize_changed", "1.0", tk.END)
        for start, end in spans:
            self.sanitize_output_text.tag_add("sanitize_changed", f"1.0+{start}c", f"1.0+{end}c")
        summary = ", ".join(
            f"{SANITIZE_CATEGORY_LABELS[cat]}: {counts[cat]}" for cat in SANITIZE_CATEGORIES if counts[cat]
        )
        self.sanitize_status_var.set(f"Replaced - {summary}" if summary else "Nothing matched to redact.")

    def _copy_sanitized_output(self):
        text = self.sanitize_output_text.get("1.0", tk.END)
        if not text.strip():
            messagebox.showinfo("Nothing to Copy", "Sanitize some logs first.")
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.sanitize_status_var.set("Sanitized output copied to clipboard.")

    # ---- Text Tools tab ----
    # A general-purpose scratch pad of text-munging operations that have
    # nothing to do with the structured log parsing/sanitizing above -
    # decoding an obfuscated blob, pulling out just the IOCs, or defanging
    # a URL before it goes in a ticket. Any number of operations can be
    # checked at once; apply_text_tools() (parser_core.py) runs whichever
    # ones are selected in one fixed, sensible order - decode first, then
    # extract, then clean up, then defang last - regardless of the order
    # the checkboxes happen to be ticked in, so the result is always the
    # same for a given set of selections.

    def _build_texttools_tab(self):
        op_row = WrapToolbar(self.texttools_tab, padding=(8, 8))
        op_row.pack(fill=tk.X)
        op_row.add(ttk.Label(op_row, text="Operations", style="Section.TLabel"), padx=(0, 2))
        op_row.add(self._info_icon(
            op_row,
            "Paste text, check one or more operations, and click Apply. UTC Time converts every "
            "UTC timestamp to Pacific, Mountain and Eastern time. Checked operations always "
            "run in this order: decode (Base64/Hex/URL) and time conversion, then extract (Email/IP/File Path), then "
            "clean up (whitespace/sort/dedupe), then Defang last - no matter which order you check "
            "them in. Checking several Extract options pulls each kind of value from the same input "
            "and combines the results.",
        ), padx=(2, 8))
        self.texttool_vars = {}
        for key, label, _func in TEXT_TOOL_OPERATIONS:
            var = tk.BooleanVar(value=False)
            self.texttool_vars[key] = var
            op_row.add(ttk.Checkbutton(op_row, text=label, variable=var), padx=6)

        paned = ttk.PanedWindow(self.texttools_tab, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=(4, 8))

        # ---- left: paste text to process ----
        left = ttk.Frame(paned)
        paned.add(left, weight=1)
        self._section_header(left, "Paste Text")
        self.texttool_input_text = tk.Text(left, wrap="none", undo=True, font=(MONO_FAMILY, 10), borderwidth=0)
        self.texttool_input_text.pack(fill=tk.BOTH, expand=True, pady=(0, 6))
        self._text_widgets.append((self.texttool_input_text, MONO_FAMILY, 0))

        left_btn_row = WrapToolbar(left)
        left_btn_row.pack(fill=tk.X, pady=(0, 6))
        left_btn_row.add(ttk.Button(left_btn_row, text="Apply", command=self._do_text_tools, style="Accent.TButton"), padx=0)
        left_btn_row.add(ttk.Button(left_btn_row, text="Clear", command=lambda: self.texttool_input_text.delete("1.0", tk.END)), padx=6)

        # ---- right: result ----
        right = ttk.Frame(paned, padding=(8, 0, 0, 0))
        paned.add(right, weight=1)
        self._section_header(right, "Result", buttons=(
            ("Copy", self._copy_texttool_output),
            ("Clear", lambda: self.texttool_output_text.delete("1.0", tk.END)),
        ))
        self.texttool_output_text = tk.Text(right, wrap="none", undo=True, font=(MONO_FAMILY, 10), borderwidth=0)
        self.texttool_output_text.pack(fill=tk.BOTH, expand=True, pady=(0, 4))
        self._text_widgets.append((self.texttool_output_text, MONO_FAMILY, 0))

        self.texttool_status_var = tk.StringVar(value="Check operations above, then click Apply.")
        ttk.Label(
            right, textvariable=self.texttool_status_var, style="Muted.TLabel",
            wraplength=500, justify="left",
        ).pack(anchor="w", pady=(0, 4))

    def _do_text_tools(self):
        text = self.texttool_input_text.get("1.0", tk.END)
        if not text.strip():
            messagebox.showinfo("Nothing to Process", "Paste some text first.")
            return
        selected = [key for key, var in self.texttool_vars.items() if var.get()]
        if not selected:
            messagebox.showinfo("No Operation Selected", "Check at least one operation above.")
            return
        result = apply_text_tools(text, selected)
        self.texttool_output_text.delete("1.0", tk.END)
        self.texttool_output_text.insert("1.0", result)
        applied = ", ".join(label for key, label, _func in TEXT_TOOL_OPERATIONS if key in selected)
        if result.strip():
            self.texttool_status_var.set(f"Applied: {applied}")
        else:
            self.texttool_status_var.set(f"Applied: {applied} (nothing left in the result).")

    def _copy_texttool_output(self):
        text = self.texttool_output_text.get("1.0", tk.END)
        if not text.strip():
            messagebox.showinfo("Nothing to Copy", "Run an operation first.")
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.texttool_status_var.set("Result copied to clipboard.")

    # ---- Field Mappings tab ----

    def _build_mapping_tab(self):
        info = (
            "Field mappings control how pasted JSON logs are recognized and turned "
            "into fields like user, host, process, etc. Add a field to an existing "
            "profile, or create a brand-new profile for a log/alert type that isn't "
            "recognized yet - once a field is mapped here it's immediately usable "
            "as {field} or #field in your templates."
        )
        paned = ttk.PanedWindow(self.mapping_tab, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        # ---- left: list of profiles and their fields ----
        left = ttk.Frame(paned)
        paned.add(left, weight=1)
        self._section_header(left, "Profiles & Fields", info=info)
        # Actions packed to the bottom first so they always stay visible,
        # as an even 2-column grid instead of ragged wrapping rows.
        map_btns, _ = self._button_grid(left, [
            ("Move Up", lambda: self._move_selected_mapping_field(-1)),
            ("Move Down", lambda: self._move_selected_mapping_field(1)),
            ("Rename Profile", self._rename_selected_profile),
            ("Delete Selected", self._delete_selected_mapping),
            ("Export...", self._export_mapping_profiles),
            ("Import...", self._import_mapping_profiles),
        ], columns=2)
        map_btns.pack(side=tk.BOTTOM, fill=tk.X, pady=(6, 0))
        self.mapping_tree = ttk.Treeview(left, columns=("path",), show="tree headings", height=24)
        self.mapping_tree.heading("#0", text="Profile / Field")
        self.mapping_tree.heading("path", text="JSON Key / Path")
        self.mapping_tree.column("#0", width=200)
        self.mapping_tree.column("path", width=260)
        self.mapping_tree.pack(fill=tk.BOTH, expand=True)
        self.mapping_tree.bind("<<TreeviewSelect>>", self._on_mapping_tree_select)

        # ---- right: add field / create profile / advanced ----
        right = ttk.Frame(paned, padding=(8, 0, 0, 0))
        paned.add(right, weight=1)

        def _label_with_info(parent, text, tip, row):
            cell = ttk.Frame(parent)
            cell.grid(row=row, column=0, sticky="w", pady=2)
            ttk.Label(cell, text=text).pack(side=tk.LEFT)
            if tip:
                self._info_icon(cell, tip).pack(side=tk.LEFT, padx=(4, 0))

        add_frame = ttk.LabelFrame(right, text="Add / Update a Field", padding=8)
        add_frame.pack(fill=tk.X, pady=(0, 10))
        add_frame.columnconfigure(1, weight=1)
        _label_with_info(add_frame, "Profile:", None, 0)
        self.map_target_profile_var = tk.StringVar()
        self.map_target_profile_combo = ttk.Combobox(add_frame, textvariable=self.map_target_profile_var, state="readonly", width=16)
        self.map_target_profile_combo.grid(row=0, column=1, sticky="ew", padx=(8, 0), pady=2)

        _label_with_info(add_frame, "Field name:", "Becomes {field} / #field in templates, e.g. user, src_ip, geoip_city.", 1)
        self.map_field_name_var = tk.StringVar()
        ttk.Entry(add_frame, textvariable=self.map_field_name_var, width=16).grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=2)

        help_txt = (
            "Examples: \"userPrincipalName\" (top-level key), \"source_json.ClientIP\" "
            "(nested), \"Parameters[Name=ForwardTo].Value\" (find a Name/Value pair in "
            "a list - common in O365/Rapid7 audit logs), \"signing_chain[0].subject\" "
            "(list index). Type literal:Some Text instead of a path for a fixed value."
        )
        _label_with_info(add_frame, "JSON key / path:", help_txt, 2)
        self.map_field_path_var = tk.StringVar()
        ttk.Entry(add_frame, textvariable=self.map_field_path_var, width=16).grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=2)

        _label_with_info(add_frame, "Transform:", "Optional - reshapes the extracted value (leave as (none) to use it as-is).", 3)
        self.map_transform_var = tk.StringVar(value="(none)")
        ttk.Combobox(add_frame, textvariable=self.map_transform_var, values=["(none)"] + list(TRANSFORMS.keys()), state="readonly", width=16).grid(row=3, column=1, sticky="ew", padx=(8, 0), pady=2)

        ttk.Button(add_frame, text="Add / Update Field", command=self._add_or_update_field, style="Accent.TButton").grid(row=4, column=0, columnspan=2, sticky="ew", pady=(8, 0))

        new_profile_frame = ttk.LabelFrame(right, text="Create a New Profile", padding=8)
        new_profile_frame.pack(fill=tk.X, pady=(0, 10))
        new_profile_frame.columnconfigure(1, weight=1)
        _label_with_info(new_profile_frame, "Profile name:", "A name for the new alert/log type.", 0)
        self.new_profile_label_var = tk.StringVar()
        ttk.Entry(new_profile_frame, textvariable=self.new_profile_label_var, width=16).grid(row=0, column=1, sticky="ew", padx=(8, 0), pady=2)
        _label_with_info(
            new_profile_frame, "Detect by key(s):",
            "Comma-separated JSON key names that uniquely identify this log/alert type (e.g. a field "
            "name only this source has). After creating it, add its fields above.", 1,
        )
        self.new_profile_keys_var = tk.StringVar()
        ttk.Entry(new_profile_frame, textvariable=self.new_profile_keys_var, width=16).grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=2)
        ttk.Button(new_profile_frame, text="Create Profile", command=self._create_new_profile, style="Accent.TButton").grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 0))

        self.mapping_test_visible = False
        toggles = ttk.Frame(right)
        toggles.pack(fill=tk.X, pady=(0, 4))
        toggles.columnconfigure(0, weight=1, uniform="toggles")
        toggles.columnconfigure(1, weight=1, uniform="toggles")
        self.mapping_test_btn = ttk.Button(toggles, text="Test a Sample Log ▸", command=self._toggle_mapping_test)
        self.mapping_test_btn.grid(row=0, column=0, sticky="ew", padx=(0, 3))

        self.mapping_test_frame = ttk.Frame(right)
        test_hint = ttk.Frame(self.mapping_test_frame)
        test_hint.pack(anchor="w", pady=(2, 4))
        ttk.Label(test_hint, text="Sample Log", style="Section.TLabel").pack(side=tk.LEFT)
        self._info_icon(
            test_hint, "Paste a sample log and click Preview to see which profile matches and what "
            "fields would be extracted - without switching to the Workspace tab.",
        ).pack(side=tk.LEFT, padx=(6, 0))
        self.mapping_test_input = tk.Text(self.mapping_test_frame, height=6, wrap="none", undo=True, font=(MONO_FAMILY, 9), borderwidth=0)
        self.mapping_test_input.pack(fill=tk.BOTH, expand=False, pady=(0, 4))
        self._text_widgets.append((self.mapping_test_input, MONO_FAMILY, -1))
        test_btn_row = WrapToolbar(self.mapping_test_frame)
        test_btn_row.pack(fill=tk.X, pady=(0, 4))
        test_btn_row.add(ttk.Button(test_btn_row, text="Preview", command=self._preview_sample_log, style="Accent.TButton"), padx=0)
        test_btn_row.add(ttk.Button(test_btn_row, text="Clear", command=self._clear_mapping_test), padx=6)
        self.mapping_test_output = tk.Text(self.mapping_test_frame, height=10, wrap="word", font=(MONO_FAMILY, 9), borderwidth=0, state="disabled")
        self.mapping_test_output.pack(fill=tk.BOTH, expand=True, pady=(0, 4))
        self._text_widgets.append((self.mapping_test_output, MONO_FAMILY, -1))

        self.mapping_advanced_visible = False
        self.mapping_advanced_btn = ttk.Button(toggles, text="Raw JSON (Advanced) ▸", command=self._toggle_mapping_advanced)
        self.mapping_advanced_btn.grid(row=0, column=1, sticky="ew", padx=(3, 0))

        self.mapping_advanced_frame = ttk.Frame(right)
        self.mapping_text = tk.Text(self.mapping_advanced_frame, wrap="none", undo=True, height=14, font=(MONO_FAMILY, 10), borderwidth=0)
        self.mapping_text.pack(fill=tk.BOTH, expand=True, pady=(4, 4))
        self._text_widgets.append((self.mapping_text, MONO_FAMILY, 0))
        adv_btn_row = WrapToolbar(self.mapping_advanced_frame)
        adv_btn_row.pack(fill=tk.X)
        adv_btn_row.add(ttk.Button(adv_btn_row, text="Reload from File", command=self._reload_mapping_file), padx=0)
        adv_btn_row.add(ttk.Button(adv_btn_row, text="Save Raw JSON", command=self._save_mapping_file), padx=6)

        self._refresh_mapping_tree()

    def _toggle_mapping_advanced(self):
        self.mapping_advanced_visible = not self.mapping_advanced_visible
        if self.mapping_advanced_visible:
            self._reload_mapping_file()
            self.mapping_advanced_frame.pack(fill=tk.BOTH, expand=True, pady=(4, 0))
            self.mapping_advanced_btn.config(text="Raw JSON (Advanced) \u25be")
        else:
            self.mapping_advanced_frame.pack_forget()
            self.mapping_advanced_btn.config(text="Raw JSON (Advanced) \u25b8")

    def _toggle_mapping_test(self):
        self.mapping_test_visible = not self.mapping_test_visible
        if self.mapping_test_visible:
            self.mapping_test_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 8))
            self.mapping_test_btn.config(text="Test a Sample Log \u25be")
        else:
            self.mapping_test_frame.pack_forget()
            self.mapping_test_btn.config(text="Test a Sample Log \u25b8")

    def _preview_sample_log(self):
        """Parse whatever's pasted in the test box using the live field
        mappings config and show the detected profile + extracted fields
        + warnings, mirroring parse_logs() on the Workspace tab but
        without touching the real workspace state."""
        if self.mapper is None:
            messagebox.showerror("Field Mapping Error", "field_mappings.json failed to load; preview is unavailable.")
            return
        raw = self.mapping_test_input.get("1.0", tk.END)
        result = self.mapper.parse(raw)

        lines = []
        if result["label"]:
            lines.append(f"Detected profile: {result['label']}")
        else:
            lines.append("Detected profile: none (could not parse input)")
        lines.append(f"Matched: {'yes' if result['matched'] else 'no (generic fallback used)'}")
        if result["warnings"]:
            lines.append("")
            lines.append("Warnings:")
            for w in result["warnings"]:
                lines.append(f"  - {w}")
        lines.append("")
        lines.append("Extracted fields:")
        any_field = False
        for k in result["field_order"]:
            v = result["canonical"].get(k, "")
            if v:
                lines.append(f"  {field_label(k)}: {v}")
                any_field = True
        if not any_field:
            lines.append("  (none)")

        self.mapping_test_output.config(state="normal")
        self.mapping_test_output.delete("1.0", tk.END)
        self.mapping_test_output.insert(tk.END, "\n".join(lines))
        self.mapping_test_output.config(state="disabled")

    def _clear_mapping_test(self):
        self.mapping_test_input.delete("1.0", tk.END)
        self.mapping_test_output.config(state="normal")
        self.mapping_test_output.delete("1.0", tk.END)
        self.mapping_test_output.config(state="disabled")

    def _get_profile_by_id(self, pid):
        if self.mapper is None:
            return None
        for p in self.mapper.config.get("profiles", []):
            if p["id"] == pid:
                return p
        return None

    def _refresh_mapping_tree(self):
        for row in self.mapping_tree.get_children():
            self.mapping_tree.delete(row)
        self._mapping_profile_id_by_label = {}
        labels = []
        if self.mapper is None:
            return
        row_idx = 0
        for profile in self.mapper.config.get("profiles", []):
            pid = profile["id"]
            label = profile["label"]
            self._mapping_profile_id_by_label[label] = pid
            labels.append(label)
            detect_summary = "detects: " + ", ".join(profile.get("detect_keys", []))
            self.mapping_tree.insert("", tk.END, iid=pid, text=label, values=(detect_summary,), open=False, tags=self._zebra_tags(row_idx))
            row_idx += 1
            for field_name, spec in profile.get("fields", {}).items():
                self.mapping_tree.insert(pid, tk.END, iid=f"{pid}::{field_name}", text=field_name, values=(spec or "(not mapped)",), tags=self._zebra_tags(row_idx))
                row_idx += 1
        self.map_target_profile_combo["values"] = labels
        if labels and self.map_target_profile_var.get() not in labels:
            self.map_target_profile_var.set(labels[0])

        # Workspace tab's manual profile-override dropdown - kept in sync
        # here too so a profile that gets renamed/deleted in the Field
        # Mappings tab never leaves a stale/dangling choice selected.
        if hasattr(self, "profile_override_combo"):
            override_values = [self.PROFILE_OVERRIDE_AUTO] + labels
            self.profile_override_combo["values"] = override_values
            if self.profile_override_var.get() not in override_values:
                self.profile_override_var.set(self.PROFILE_OVERRIDE_AUTO)

        # The query template edit form's Profile choices - same staleness
        # concern as the Workspace dropdown above.
        self._refresh_query_profile_choices()

    def _on_mapping_tree_select(self, event):
        sel = self.mapping_tree.selection()
        if not sel:
            return
        iid = sel[0]
        if "::" in iid:
            pid, field_name = iid.split("::", 1)
            profile = self._get_profile_by_id(pid)
            if not profile:
                return
            self.map_target_profile_var.set(profile["label"])
            self.map_field_name_var.set(field_name)
            spec = profile["fields"].get(field_name, "")
            if "::" in spec and not spec.startswith("literal:"):
                path, transform = spec.split("::", 1)
                if transform in TRANSFORMS:
                    self.map_field_path_var.set(path)
                    self.map_transform_var.set(transform)
                else:
                    self.map_field_path_var.set(spec)
                    self.map_transform_var.set("(none)")
            else:
                self.map_field_path_var.set(spec)
                self.map_transform_var.set("(none)")
        else:
            profile = self._get_profile_by_id(iid)
            if profile:
                self.map_target_profile_var.set(profile["label"])
            self.map_field_name_var.set("")
            self.map_field_path_var.set("")
            self.map_transform_var.set("(none)")

    def _add_or_update_field(self):
        if self.mapper is None:
            return
        label = self.map_target_profile_var.get()
        pid = self._mapping_profile_id_by_label.get(label)
        if not pid:
            messagebox.showwarning("No Profile Selected", "Choose or create a profile first.")
            return
        profile = self._get_profile_by_id(pid)
        if not profile:
            return
        field_name_raw = self.map_field_name_var.get().strip()
        if not field_name_raw:
            messagebox.showwarning("Missing Field Name", "Enter a field name.")
            return
        field_name = re.sub(r"\W+", "_", field_name_raw).strip("_").lower()
        if not field_name:
            messagebox.showwarning("Invalid Field Name", "Field name must contain letters, numbers, or underscores.")
            return
        path = self.map_field_path_var.get().strip()
        if not path:
            messagebox.showwarning("Missing JSON Key", "Enter the JSON key or path to pull this field from.")
            return
        transform = self.map_transform_var.get()
        if transform and transform != "(none)" and not path.startswith("literal:"):
            spec = f"{path}::{transform}"
        else:
            spec = path
        profile["fields"][field_name] = spec
        self.mapper.save_config(self.mapper.config)
        self._refresh_mapping_tree()
        new_iid = f"{pid}::{field_name}"
        self.mapping_tree.item(pid, open=True)
        self.mapping_tree.selection_set(new_iid)
        self.mapping_tree.see(new_iid)
        messagebox.showinfo("Saved", f"Field '{field_name}' saved to '{profile['label']}'. It's now usable as {{{field_name}}} or #{field_name} in templates.")

    def _create_new_profile(self):
        if self.mapper is None:
            return
        label = self.new_profile_label_var.get().strip()
        keys_raw = self.new_profile_keys_var.get().strip()
        if not label:
            messagebox.showwarning("Missing Name", "Enter a profile name.")
            return
        detect_keys = [k.strip() for k in keys_raw.split(",") if k.strip()]
        if not detect_keys:
            messagebox.showwarning("Missing Detect Keys", "Enter at least one JSON key that identifies this log type.")
            return
        existing_ids = {p["id"] for p in self.mapper.config.get("profiles", [])}
        base_id = re.sub(r"[^a-z0-9]+", "_", label.strip().lower()).strip("_") or "profile"
        pid = base_id
        n = 2
        while pid in existing_ids:
            pid = f"{base_id}_{n}"
            n += 1
        new_profile = {
            "id": pid,
            "label": label,
            "detect_keys": detect_keys,
            "fields": {k: "" for k in CANONICAL_FIELDS},
        }
        self.mapper.config.setdefault("profiles", []).insert(0, new_profile)
        self.mapper.save_config(self.mapper.config)
        self._refresh_mapping_tree()
        self.map_target_profile_var.set(label)
        self.mapping_tree.item(pid, open=True)
        self.mapping_tree.selection_set(pid)
        self.new_profile_label_var.set("")
        self.new_profile_keys_var.set("")
        messagebox.showinfo(
            "Profile Created",
            f"Profile '{label}' created with the standard baseline fields (blank). "
            f"Now use 'Add / Update Field' above to map its real JSON keys - each one "
            f"you add becomes usable as a placeholder in your templates.",
        )

    def _move_selected_mapping_field(self, direction):
        """Moves the currently selected field up (direction=-1) or down
        (direction=+1) within its profile's field order. A profile's
        'fields' dict is an ordinary Python dict, so its key order IS its
        display order - both here in the mapping_tree and, more
        importantly, in the Extracted Fields table after a log is parsed
        (parse() builds field_order straight from
        list(profile["fields"].keys())). New fields always get appended
        to the end when added, so without a way to move them, anything
        added after the fact (like a commonly-wanted Timestamp) is stuck
        at the bottom forever instead of grouped with related fields
        near the top."""
        if self.mapper is None:
            return
        sel = self.mapping_tree.selection()
        if not sel or "::" not in sel[0]:
            messagebox.showwarning("No Field Selected", "Select a field (not a profile) to reorder.")
            return
        pid, field_name = sel[0].split("::", 1)
        profile = self._get_profile_by_id(pid)
        if not profile:
            return
        keys = list(profile["fields"].keys())
        if field_name not in keys:
            return
        idx = keys.index(field_name)
        new_idx = idx + direction
        if new_idx < 0 or new_idx >= len(keys):
            # Already at the top/bottom - nothing to do. No popup for
            # this since it's a harmless, easily-repeated action (unlike
            # delete, which is destructive and worth confirming).
            return
        keys[idx], keys[new_idx] = keys[new_idx], keys[idx]
        profile["fields"] = {k: profile["fields"][k] for k in keys}
        self.mapper.save_config(self.mapper.config)
        self._refresh_mapping_tree()
        new_iid = f"{pid}::{field_name}"
        self.mapping_tree.item(pid, open=True)
        self.mapping_tree.selection_set(new_iid)
        self.mapping_tree.see(new_iid)

    def _rename_selected_profile(self):
        """Renames a profile's display LABEL only - its id (used
        internally to link saved incidents, query templates, and the
        profile-override dropdowns to this profile) never changes, so
        renaming is always safe and never breaks anything already
        pointing at this profile. Every place a profile label is shown
        (Field Mappings tree, Workspace/Query Builder profile-override
        dropdowns, Query Builder's template picker/profile choices) is
        refreshed immediately via _refresh_mapping_tree()."""
        if self.mapper is None:
            return
        sel = self.mapping_tree.selection()
        if not sel or "::" in sel[0]:
            messagebox.showwarning("No Profile Selected", "Select a profile (not a field) to rename.")
            return
        pid = sel[0]
        profile = self._get_profile_by_id(pid)
        if not profile:
            return
        new_label = simpledialog.askstring(
            "Rename Profile", "New name for this profile:",
            initialvalue=profile["label"], parent=self,
        )
        if new_label is None:
            return
        new_label = new_label.strip()
        if not new_label:
            messagebox.showwarning("Invalid Name", "Profile name can't be blank.")
            return
        if new_label == profile["label"]:
            return
        # Every dropdown that lists profiles (Workspace/Query Builder
        # profile-override, Query Builder's own template-editor Profile
        # choice) is keyed by label, so two profiles sharing one label
        # would make those dropdowns ambiguous - block it up front rather
        # than let it silently collide later.
        if any(p["label"] == new_label for p in self.mapper.config.get("profiles", []) if p["id"] != pid):
            messagebox.showwarning("Name Already Used", f"Another profile is already named '{new_label}'. Choose a different name.")
            return
        profile["label"] = new_label
        self.mapper.save_config(self.mapper.config)
        self._refresh_mapping_tree()
        # The Templates list and the Query Builder picker both cache each
        # query's profile label as of their last draw - rebuild the
        # label maps and both so a renamed profile doesn't leave stale
        # names sitting there until the next unrelated edit.
        self._refresh_query_profile_choices()
        self._refresh_template_lists()
        self.mapping_tree.item(pid, open=True)
        self.mapping_tree.selection_set(pid)
        self.mapping_tree.see(pid)
        messagebox.showinfo("Renamed", f"Profile renamed to '{new_label}'.")

    def _delete_selected_mapping(self):
        if self.mapper is None:
            return
        sel = self.mapping_tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Select a profile or field to delete.")
            return
        iid = sel[0]
        if "::" in iid:
            pid, field_name = iid.split("::", 1)
            profile = self._get_profile_by_id(pid)
            if not profile:
                return
            if messagebox.askyesno("Delete Field", f"Delete field '{field_name}' from '{profile['label']}'?"):
                profile["fields"].pop(field_name, None)
                self.mapper.save_config(self.mapper.config)
                self._refresh_mapping_tree()
        else:
            profile = self._get_profile_by_id(iid)
            if not profile:
                return
            if messagebox.askyesno("Delete Profile", f"Delete the entire '{profile['label']}' profile? This cannot be undone."):
                self.mapper.config["profiles"] = [p for p in self.mapper.config.get("profiles", []) if p["id"] != iid]
                self.mapper.save_config(self.mapper.config)
                self._refresh_mapping_tree()

    def _selected_mapping_profile_ids(self):
        """Profile ids implied by the current tree selection - selecting a
        field row counts as selecting its parent profile."""
        ids = set()
        for iid in self.mapping_tree.selection():
            ids.add(iid.split("::", 1)[0])
        return ids

    def _export_mapping_profiles(self):
        """Export the selected profile(s), or every profile if none are
        selected, to a JSON file another analyst can import - the
        standard way to hand off a custom log-type mapping."""
        if self.mapper is None:
            return
        ids = self._selected_mapping_profile_ids()
        data = self.mapper.export_profiles(ids or None)
        if not data:
            messagebox.showinfo("Nothing to Export", "No profiles to export.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON file", "*.json")],
            initialfile="alertforge_field_mappings.json",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"profiles": data}, f, indent=2)
        messagebox.showinfo("Exported", f"Exported {len(data)} profile(s) to:\n{path}")

    def _import_mapping_profiles(self):
        """Import field-mapping profiles from a JSON file shared by another
        analyst. Profiles are matched by id - an id that already exists is
        skipped unless the analyst chooses to overwrite it."""
        if self.mapper is None:
            return
        path = filedialog.askopenfilename(filetypes=[("JSON file", "*.json"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            messagebox.showerror("Import Failed", f"Could not read that file:\n{e}")
            return
        profiles = raw.get("profiles") if isinstance(raw, dict) else raw
        if not isinstance(profiles, list):
            messagebox.showerror("Import Failed", "That file doesn't look like an AlertForge field mappings export.")
            return

        imported, skipped = self.mapper.import_profiles(profiles)
        if skipped:
            overwrite = messagebox.askyesno(
                "Duplicate Profiles",
                f"{len(skipped)} profile(s) already exist with the same id and were skipped:\n"
                + ", ".join(skipped)
                + "\n\nOverwrite them with the imported versions?",
            )
            if overwrite:
                to_overwrite = [p for p in profiles if isinstance(p, dict) and p.get("id") in skipped]
                more_imported, _ = self.mapper.import_profiles(to_overwrite, overwrite=True)
                imported += more_imported
                skipped = []

        self._refresh_mapping_tree()
        msg = f"Imported {imported} profile(s)."
        if skipped:
            msg += f" Skipped {len(skipped)} duplicate(s)."
        messagebox.showinfo("Import Complete", msg)

    def _reload_mapping_file(self):
        if self.mapper is None:
            return
        self.mapping_text.delete("1.0", tk.END)
        try:
            self.mapping_text.insert(tk.END, self.mapper.raw_text())
        except Exception as e:
            messagebox.showerror("Error", f"Could not read field_mappings.json:\n{e}")

    def _save_mapping_file(self):
        if self.mapper is None:
            return
        raw = self.mapping_text.get("1.0", tk.END)
        try:
            self.mapper.save_raw(raw)
        except json.JSONDecodeError as e:
            messagebox.showerror("Invalid JSON", f"Could not save - JSON is invalid:\n{e}")
            return
        self._refresh_mapping_tree()
        messagebox.showinfo("Saved", "field_mappings.json updated.")


def main():
    app = SOCNotesApp()
    app.mainloop()


if __name__ == "__main__":
    main()

