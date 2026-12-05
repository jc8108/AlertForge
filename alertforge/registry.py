"""Finds, loads and keeps track of plugins and what they register.

Built-in plugins are listed in alertforge/builtin/__init__.py (explicit
imports, so PyInstaller bundles them). Drop-in plugins are loaded from an
`integrations/` folder next to the app: either `integrations/<name>/plugin.py`
or `integrations/<name>.py`, each defining one or more Plugin subclasses.

A plugin that fails to import or register is skipped and its error kept in
`errors` (shown in View > Plugins...) - one broken plugin never stops the app.
"""

import importlib.util
import os
import sys
import traceback

from .api import ActionSpec, Plugin, PluginContext, TabSpec


class LoadedPlugin:
    def __init__(self, plugin, origin, ctx):
        self.plugin = plugin
        self.origin = origin   # "built-in" or the file path it came from
        self.ctx = ctx


class PluginRegistry:
    def __init__(self, bridge, disabled_ids=()):
        """`bridge` implements the app side of PluginContext (see
        AppBridge in app.py). `disabled_ids` are plugin ids not to load."""
        self.bridge = bridge
        self.disabled_ids = set(disabled_ids)
        self.plugins: list[LoadedPlugin] = []
        self.tabs: list[TabSpec] = []
        self.actions: list[ActionSpec] = []
        self.errors: list[tuple[str, str]] = []   # (where, traceback text)
        self.skipped: list[tuple[str, str]] = []  # (plugin id, name) disabled by the user
        self._listeners: dict[str, list] = {}
        self._registering = None

    # ---- called by PluginContext ----
    def register_tab(self, spec: TabSpec):
        if any(t.id == spec.id for t in self.tabs):
            raise ValueError(f"Tab id {spec.id!r} is already registered")
        self.tabs.append(spec)

    def register_action(self, spec: ActionSpec):
        self.actions.append(spec)

    def subscribe(self, event_name, callback):
        self._listeners.setdefault(event_name, []).append(callback)

    def __getattr__(self, name):
        # Everything else PluginContext asks for is implemented by the app.
        return getattr(self.bridge, name)

    # ---- loading ----
    def load_builtin(self, plugin_classes):
        for cls in plugin_classes:
            self._load_class(cls, "built-in")

    def load_folder(self, folder):
        """Load drop-in plugins from `folder` (missing folder = none)."""
        if not folder or not os.path.isdir(folder):
            return
        for entry in sorted(os.listdir(folder)):
            path = os.path.join(folder, entry)
            if os.path.isdir(path):
                path = os.path.join(path, "plugin.py")
                if not os.path.isfile(path):
                    continue
            elif not (entry.endswith(".py") and not entry.startswith("_")):
                continue
            try:
                module = self._import_file(path)
            except Exception:
                self.errors.append((path, traceback.format_exc()))
                continue
            found = [obj for obj in vars(module).values()
                     if isinstance(obj, type) and issubclass(obj, Plugin) and obj is not Plugin
                     and obj.__module__ == module.__name__]
            if not found:
                self.errors.append((path, "No Plugin subclass found in this file."))
            for cls in found:
                self._load_class(cls, path)

    @staticmethod
    def _import_file(path):
        stem = os.path.basename(os.path.dirname(path)) if os.path.basename(path) == "plugin.py" else os.path.basename(path)[:-3]
        name = "alertforge_integration_" + "".join(c if c.isalnum() else "_" for c in stem) + "_plugin"
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        # Let a folder plugin import its own sibling modules.
        plugin_dir = os.path.dirname(path)
        added = plugin_dir not in sys.path
        if added:
            sys.path.insert(0, plugin_dir)
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
        finally:
            if added:
                sys.path.remove(plugin_dir)
        return module

    def _load_class(self, cls, origin):
        where = f"{getattr(cls, 'name', '') or cls.__name__} ({origin})"
        try:
            plugin = cls()
            if not plugin.id:
                raise ValueError("Plugin has no id")
            if any(p.plugin.id == plugin.id for p in self.plugins):
                raise ValueError(f"Another plugin already uses id {plugin.id!r}")
            if plugin.id in self.disabled_ids:
                self.skipped.append((plugin.id, plugin.name or plugin.id))
                return
            ctx = PluginContext(self, plugin)
            # Roll back anything a plugin registered before failing, so a
            # half-registered plugin doesn't leave orphan tabs/actions.
            tabs_before, actions_before = len(self.tabs), len(self.actions)
            listeners_before = {k: len(v) for k, v in self._listeners.items()}
            try:
                plugin.register(ctx)
            except Exception:
                del self.tabs[tabs_before:]
                del self.actions[actions_before:]
                for k, v in self._listeners.items():
                    del v[listeners_before.get(k, 0):]
                raise
            self.plugins.append(LoadedPlugin(plugin, origin, ctx))
        except Exception:
            self.errors.append((where, traceback.format_exc()))

    # ---- using what was registered ----
    def actions_for(self, entity):
        """Actions that accept this entity, in registration order."""
        if entity is None:
            return []
        return [a for a in self.actions if not a.accepts or entity.type in a.accepts]

    def tabs_accepting(self, entity):
        if entity is None:
            return []
        return [t for t in self.tabs if t.receive and entity.type in t.accepts]

    def emit(self, event_name, *args):
        """Notify subscribers; a failing listener is recorded, not raised."""
        for cb in list(self._listeners.get(event_name, [])):
            try:
                cb(*args)
            except Exception:
                self.errors.append((f"{event_name} listener", traceback.format_exc()))

    def get(self, plugin_id):
        for p in self.plugins:
            if p.plugin.id == plugin_id:
                return p
        return None
