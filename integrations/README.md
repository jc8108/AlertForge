# integrations/

Drop-in AlertForge plugins go here: either a folder with a `plugin.py` in it
(`integrations/my_tool/plugin.py`) or a single `.py` file. Files starting with
`_` are ignored.

AlertForge loads them at startup. Check **View > Plugins...** to see what
loaded, turn plugins off, or see why one failed.

Only add plugins from people you trust - they run with your permissions.
See `PLUGINS.md` (next to `app.py`) for how to write one.
