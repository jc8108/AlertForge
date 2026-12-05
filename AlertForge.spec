# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

datas = []
datas += collect_data_files('spellchecker')
datas += copy_metadata('keyring')
# Built-in IR Agent plugin's default search categories (copied to
# plugin_data/investigate/ on first run).
datas += [('alertforge/builtin/ir_agent/log_categories.json', 'alertforge/builtin/ir_agent')]


a = Analysis(
    ['app.py'],
    pathex=[],
    binaries=[],
    datas=datas,
    # alertforge: built-in plugins + the full plugin API, so drop-in plugins
    # in integrations/ can import anything from it. requests: IR Agent and
    # a common dependency for integrations.
    hiddenimports=collect_submodules('keyring') + collect_submodules('alertforge') + collect_submodules('requests')
    + ['keyring.backends.Windows', 'win32ctypes.pywin32'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='AlertForge',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
