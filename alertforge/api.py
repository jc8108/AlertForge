"""The plugin contract - the only module a plugin needs to import.

A plugin is a class deriving from `Plugin`. AlertForge creates it once at
startup and calls `register(ctx)`, where `ctx` is a `PluginContext`: the
plugin's handle on the app. Through it the plugin adds tabs and right-click
actions, reads its settings and secrets, reads the parsed log, inserts text
into Analysis/Output, and runs slow work in the background.

Keep this surface small and stable: a plugin written against it should keep
working as AlertForge's internals change. Only `build_tab` / `build_settings`
callbacks touch Tkinter; everything else is plain Python.

Minimal example (integrations/hello/plugin.py):

    from alertforge.api import Plugin, EntityType

    class Hello(Plugin):
        id = "hello"
        name = "Hello"

        def register(self, ctx):
            ctx.add_action("Say hello", self.hello, accepts=[EntityType.IP])

        def hello(self, ctx, entity):
            ctx.show_info("Hello", f"You sent {entity.value}")
"""

from dataclasses import dataclass, field
from typing import Any, Callable

from .entities import Entity, EntityType, detect_entity, entity_from_field, text_entity  # re-exported
from .queries import entity_values, fill_query  # re-exported

__all__ = [
    "Plugin", "PluginContext", "Setting", "TabSpec", "ActionSpec",
    "Entity", "EntityType", "detect_entity", "entity_from_field", "text_entity",
    "entity_values", "fill_query", "API_VERSION",
]

# Bumped only when something in PluginContext changes incompatibly.
API_VERSION = 1


@dataclass
class Setting:
    """A plugin setting shown on the plugin's page in Settings.

    kind: "text", "folder", "file", "choice" (needs `choices`), "bool", or
    "secret" (stored in Windows Credential Manager, never in a file).
    """
    key: str
    label: str
    default: Any = ""
    kind: str = "text"
    help: str = ""
    choices: list = field(default_factory=list)


@dataclass
class TabSpec:
    id: str                      # stable id, persisted in Show/Hide Tabs
    label: str                   # text on the tab
    build: Callable              # build(parent_frame) -> None
    intro: str = ""              # one-line description shown at the top
    accepts: tuple = ()          # entity types it can receive via "Send to"
    receive: Callable = None     # receive(entity) when something is sent here
    after: str = ""              # place after this tab id ("" = at the end)


@dataclass
class ActionSpec:
    label: Any                   # menu text, e.g. "Send to IR Agent" - or a
                                 # function returning it (e.g. from a setting)
    run: Callable                # run(entity) -> None
    accepts: tuple = ()          # entity types; empty = any
    plugin_id: str = ""


class Plugin:
    """Base class. Set `id` (stable, lowercase), `name` and optionally
    `description`, `version` and `settings`, then override register()."""
    id: str = ""
    name: str = ""
    description: str = ""
    version: str = "1.0"
    settings: list = []

    def register(self, ctx: "PluginContext") -> None:
        raise NotImplementedError

    def build_settings(self, ctx: "PluginContext", parent) -> "Callable | None":
        """Optional extra Settings UI below the declared `settings` form.
        Return a callable to run on Save (return False / raise to abort),
        or None."""
        return None


class PluginContext:
    """What a plugin can do. AlertForge passes one per plugin; settings and
    secrets are automatically namespaced to that plugin."""

    def __init__(self, host, plugin: Plugin):
        self._host = host
        self.plugin = plugin

    # ---- registering UI ----
    def add_tab(self, label, build, *, id=None, intro="", accepts=(), receive=None, after=""):
        self._host.register_tab(TabSpec(id or self.plugin.id, label, build, intro, tuple(accepts), receive, after))

    def add_action(self, label, run, *, accepts=()):
        """`label` is the menu text, or a function returning it (read each
        time the menu opens). accepts=[] = every value, including TEXT."""
        self._host.register_action(ActionSpec(label, run, tuple(accepts), self.plugin.id))

    def on(self, event_name, callback):
        """Subscribe to an app event: "log_parsed" (fields dict),
        "incident_loaded" (incident id), "incident_saved" (incident id)."""
        self._host.subscribe(event_name, callback)

    # ---- the current incident ----
    def get_parsed_fields(self) -> dict:
        return self._host.get_parsed_fields()

    def get_log_profile(self) -> str:
        return self._host.get_log_profile()

    def get_raw_log(self) -> str:
        """The text currently pasted in the Workspace log box."""
        return self._host.get_raw_log()

    def insert_text(self, target: str, text: str) -> None:
        """target: "analysis" or "output"."""
        self._host.insert_text(target, text)

    def show_tab(self, tab_id: str) -> None:
        self._host.show_tab(tab_id)

    def send_to(self, tab_id: str, entity: Entity) -> None:
        """Same as right-click > Send to <tab>: switch to the tab and hand
        it the entity. tab_id is "query" or a plugin tab's id (e.g.
        "investigate"). Raises ValueError if that tab can't take it."""
        self._host.send_entity(tab_id, entity)

    def list_query_templates(self, syntax: str = "") -> list:
        """The analyst's query templates (Templates tab), read-only:
        [{"syntax": "kql"|"leql", "label": ..., "body": ...}]. Fill one
        for a value with fill_query(body, entity_values(type, value))."""
        return self._host.list_query_templates(syntax)

    def share_with_ask_ai(self, label: str, text: str) -> None:
        """Offer `text` as optional context in the Ask AI tab."""
        self._host.share_with_ask_ai(label, text)

    # ---- settings & secrets (namespaced to this plugin) ----
    def get_setting(self, key, default=None):
        return self._host.get_plugin_setting(self.plugin.id, key, default)

    def set_setting(self, key, value) -> None:
        self._host.set_plugin_setting(self.plugin.id, key, value)

    def get_secret(self, key) -> "str | None":
        return self._host.get_secret(f"plugin.{self.plugin.id}.{key}")

    def set_secret(self, key, value) -> None:
        """Empty value deletes. Raises if secure storage is unavailable -
        secrets are never written to a plain file."""
        self._host.set_secret(f"plugin.{self.plugin.id}.{key}", value)

    def secrets_available(self) -> bool:
        return self._host.secrets_available()

    def data_path(self, name: str) -> str:
        """Path for this plugin's own data file, next to alertforge.db."""
        return self._host.plugin_data_path(self.plugin.id, name)

    # ---- running work ----
    def run_in_background(self, work, on_done, on_progress=None):
        """Run work(progress) on a worker thread. `progress(msg)` may be
        called from the worker; on_progress(msg) and on_done(result, error)
        are always called back on the UI thread."""
        self._host.run_in_background(work, on_done, on_progress)

    # ---- small UI conveniences ----
    def copy_to_clipboard(self, text: str) -> None:
        self._host.copy_to_clipboard(text)

    def open_url(self, url: str) -> None:
        self._host.open_url(url)

    def show_info(self, title, message) -> None:
        self._host.show_message("info", title, message)

    def show_error(self, title, message) -> None:
        self._host.show_message("error", title, message)

    def ask_yes_no(self, title, message) -> bool:
        return self._host.ask_yes_no(title, message)

    @property
    def ui(self):
        """Tkinter helpers for build_tab/build_settings so plugin tabs look
        like the rest of the app: section_header, info_icon, button_grid,
        wrap_toolbar, text_box, entity_menu_for_tree."""
        return self._host.ui
