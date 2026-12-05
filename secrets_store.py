"""Where AlertForge keeps secrets (the Anthropic/OpenAI API keys): the
operating system's credential store - Windows Credential Manager on
Windows - via the `keyring` library, instead of in app_settings.json.

Why: app_settings.json sits next to the app, in the same folder that gets
copied, backed up and uploaded to shared locations. A key in that file
travels with it. The credential store is tied to the signed-in Windows
user and never lives in the app folder, so copying the folder can't leak a
key. (It does NOT protect against malware running as the same Windows
user - that account can read its own credential store.)

Every function here is deliberately small and raises SecretStoreError with
a message that's fit to show the analyst, so callers never need to know
anything about keyring's own exception types - or whether keyring is even
installed (a missing/unusable backend is reported the same way as any
other failure, never silently swallowed into "not saved").
"""

SERVICE_NAME = "AlertForge"


class SecretStoreError(Exception):
    """The credential store is missing, unusable, or refused the request."""


def _keyring():
    try:
        import keyring
        from keyring.backends import fail
    except ImportError as e:
        raise SecretStoreError(
            "The 'keyring' package isn't installed, so secure key storage isn't available."
        ) from e
    if isinstance(keyring.get_keyring(), fail.Keyring):
        raise SecretStoreError("No secure credential store is available on this system.")
    return keyring


def is_available():
    try:
        _keyring()
        return True
    except SecretStoreError:
        return False


def get_secret(name):
    """The stored secret for `name`, or None if there isn't one. Raises
    SecretStoreError if the store itself can't be used."""
    kr = _keyring()
    try:
        return kr.get_password(SERVICE_NAME, name) or None
    except Exception as e:  # keyring backends raise assorted types
        raise SecretStoreError(f"Couldn't read from the credential store: {e}") from e


def set_secret(name, value):
    """Store `value` under `name`; an empty value deletes it. Raises
    SecretStoreError on any failure - callers must treat that as "NOT
    saved", never fall back to writing the secret somewhere in plain text."""
    kr = _keyring()
    try:
        if value:
            kr.set_password(SERVICE_NAME, name, value)
        else:
            try:
                kr.delete_password(SERVICE_NAME, name)
            except kr.errors.PasswordDeleteError:
                pass  # nothing stored under that name - already the desired state
    except SecretStoreError:
        raise
    except Exception as e:
        raise SecretStoreError(f"Couldn't save to the credential store: {e}") from e
