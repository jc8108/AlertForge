@echo off
REM Builds a standalone Windows executable for AlertForge.
REM Requires: pip install -r requirements.txt

REM --collect-data bundles pyspellchecker's word-frequency dictionary
REM files, which PyInstaller doesn't pick up automatically - without
REM this flag the built exe would silently run with spell-check
REM disabled (the app catches the missing dictionary gracefully, but
REM there's no reason to ship it broken).
REM keyring (secure API-key storage in Windows Credential Manager) finds its
REM Windows backend through package metadata + a plugin import PyInstaller
REM can't see on its own - without these three flags the built exe would
REM report "no secure credential store available" even on Windows.
REM alertforge / requests: the plugin framework and built-in plugins (IR Agent
REM needs requests), collected whole so drop-in plugins in integrations\ can
REM import any part of the plugin API. --add-data ships IR Agent's default
REM search categories file.
pyinstaller --onefile --windowed --name AlertForge --collect-data spellchecker --collect-submodules keyring --copy-metadata keyring --hidden-import keyring.backends.Windows --hidden-import win32ctypes.pywin32 --collect-submodules alertforge --collect-submodules requests --add-data "alertforge\builtin\ir_agent\log_categories.json;alertforge\builtin\ir_agent" app.py

echo.
echo Copying field_mappings.json next to the built exe...
copy /Y field_mappings.json dist\field_mappings.json

echo.
echo Done. Your executable is at dist\AlertForge.exe
echo IMPORTANT: field_mappings.json must stay in the same folder as the exe.
echo An alertforge.db file will be created there automatically on first run.
echo Optional: put drop-in plugins in an "integrations" folder next to the exe.
pause
