"""Typed entities - the things analysts right-click and "Send to ...".

An Entity is just (type, value, plus where it came from). Plugins declare
which EntityTypes an action or tab accepts, and AlertForge only offers
actions that fit what was clicked. Nothing here imports Tkinter, so the
same model works for any future UI.
"""

import ipaddress
import re
from dataclasses import dataclass, field


class EntityType:
    IP = "ip"
    EMAIL = "email"
    USER = "user"
    HOST = "host"
    HASH = "hash"
    URL = "url"
    DOMAIN = "domain"
    # Anything else - a process name, command line, event ID, ticket
    # number. Only offered to actions that take any value (accepts=[] or
    # listing TEXT), never treated as one of the indicator types above.
    TEXT = "text"

    ALL = (IP, EMAIL, USER, HOST, HASH, URL, DOMAIN)   # the indicator types
    LABELS = {
        IP: "IP address", EMAIL: "Email address", USER: "User", HOST: "Host",
        HASH: "File hash", URL: "URL", DOMAIN: "Domain", TEXT: "Text",
    }


@dataclass(frozen=True)
class Entity:
    type: str
    value: str
    # Optional context: which parsed field it came from ("src_ip"), or "selection".
    source: str = ""
    extra: dict = field(default_factory=dict, compare=False, hash=False)

    @property
    def label(self) -> str:
        return EntityType.LABELS.get(self.type, self.type)


_HASH_RE = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"(?:https?|hxxps?)://\S+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"(?=.{4,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")
_DOMAIN_USER_RE = re.compile(r"[A-Za-z0-9._-]{1,63}\\{1,2}[A-Za-z0-9._$-]{1,64}")
# A single word that's plausibly a host or user name (no spaces, no
# punctuation beyond . _ - $).
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._$-]{0,62}")


_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse", "hta", "msi", "lnk", "scr", "jar", "py",
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "txt", "csv", "log", "json", "xml",
    "zip", "rar", "7z", "gz", "tar", "iso", "img", "png", "jpg", "jpeg", "gif", "html", "htm", "eml", "msg", "tmp",
    "dat", "ini", "cfg", "conf", "yml", "yaml", "md",
}


def _refang(value: str) -> str:
    return (value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
            .replace("hxxp", "http").replace("[@]", "@"))


def detect_entity(text: str, source: str = "selection") -> "Entity | None":
    """Best-guess type for a piece of selected text. Returns None for
    anything that isn't a single plausible indicator (e.g. a sentence).

    A bare name like "jdoe" or "ws-0142" could be a user or a host;
    it's returned as HOST only if it looks like a machine name (contains a
    digit or a hyphen), otherwise USER. Actions that accept both treat
    them the same, so the guess rarely matters.
    """
    raw = (text or "").strip().strip("\"'`<>,;()[]{}")
    if not raw or len(raw) > 2048 or "\n" in raw:
        return None
    value = _refang(raw)
    try:
        ipaddress.ip_address(value)
        return Entity(EntityType.IP, value, source)
    except ValueError:
        pass
    if _HASH_RE.fullmatch(value):
        return Entity(EntityType.HASH, value.lower(), source)
    if _URL_RE.fullmatch(value):
        return Entity(EntityType.URL, value, source)
    if _EMAIL_RE.fullmatch(value):
        return Entity(EntityType.EMAIL, value, source)
    if _DOMAIN_USER_RE.fullmatch(value):
        return Entity(EntityType.USER, value, source)
    if " " in value:
        return None
    if _DOMAIN_RE.fullmatch(value) and not value.replace(".", "").isdigit():
        if value.rsplit(".", 1)[-1].lower() in _FILE_EXTENSIONS:
            return None   # svchost.exe, invoice.pdf - a file name, not a domain
        return Entity(EntityType.DOMAIN, value.lower(), source)
    if _NAME_RE.fullmatch(value):
        looks_like_host = any(c.isdigit() for c in value) or "-" in value
        return Entity(EntityType.HOST if looks_like_host else EntityType.USER, value, source)
    return None


# Parsed-field key -> entity type, for AlertForge's canonical fields and the
# common source-specific ones. Anything not listed falls back to
# detect_entity() on the value.
FIELD_ENTITY_TYPES = {
    "user": EntityType.USER,
    "host": EntityType.HOST,
    "src_ip": EntityType.IP,
    "dst_ip": EntityType.IP,
    "domain": None,  # an AD/NetBIOS domain, not a DNS indicator
    # Fields from pasted alert text with an entity table (parse_alert_text).
    "entity_accounts": EntityType.USER,
    "entity_hosts": EntityType.HOST,
    "entity_ips": EntityType.IP,
    "entity_urls": EntityType.URL,
    "entity_domains": EntityType.DOMAIN,
    "entity_mailboxes": EntityType.EMAIL,
    "entity_hashes": EntityType.HASH,
}


TEXT_MAX_LEN = 1000


def text_entity(value: str, source: str = "selection") -> "Entity | None":
    """A TEXT entity for any single-line value that isn't a recognized
    indicator, so it can still be copied or searched. None if blank,
    multi-line or very long."""
    v = (value or "").strip()
    if not v or "\n" in v or len(v) > TEXT_MAX_LEN:
        return None
    return Entity(EntityType.TEXT, v, source)


def entities_from_field(key: str, value: str) -> list:
    """Every entity in a parsed field. A field that holds several values
    joined with ';' (an aggregated alert's IP list, an entity table's
    accounts) gives one entity per value; otherwise a list of one (or none)."""
    parts = [p.strip() for p in re.split(r";|\n", value or "") if p.strip()]
    if len(parts) > 1:
        found = [e for e in (entity_from_field(key, p) for p in parts) if e is not None]
        if len(found) > 1:
            return found
    one = entity_from_field(key, value)
    return [one] if one is not None else []


def entities_in_text(text: str) -> list:
    """The separate values in a highlighted block: an entity table (value +
    type per line), or a list where every line / comma / semicolon-separated
    item is an indicator. [] for ordinary prose."""
    from parser_core import parse_entity_table   # parser_core has no UI imports
    kinds = {"entity_ips": EntityType.IP, "entity_accounts": EntityType.USER, "entity_hosts": EntityType.HOST,
             "entity_urls": EntityType.URL, "entity_domains": EntityType.DOMAIN,
             "entity_mailboxes": EntityType.EMAIL, "entity_hashes": EntityType.HASH}
    rows = parse_entity_table(text)
    if rows:
        out = []
        for field, value in rows:
            etype = kinds.get(field, EntityType.TEXT)
            if etype == EntityType.USER and _EMAIL_RE.fullmatch(value):
                etype = EntityType.EMAIL
            out.append(Entity(etype, value, "selection"))
        return out
    items = [p.strip() for p in re.split(r"[\n,;]+", text or "") if p.strip()]
    if len(items) < 2:
        return []
    found = [detect_entity(p, "selection") for p in items]
    if any(e is None for e in found):
        return []
    seen, out = set(), []
    for e in found:
        if (e.type, e.value.lower()) not in seen:
            seen.add((e.type, e.value.lower()))
            out.append(e)
    return out


def entity_from_field(key: str, value: str) -> "Entity | None":
    """Entity for a parsed field (Workspace field table). A recognized
    indicator type when the field or value says so, otherwise TEXT."""
    found = _typed_from_field(key, value)
    if found is not None:
        return found
    return text_entity(value, key)


_IP_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$|^\[([0-9A-Fa-f:.]+)\]:\d{1,5}$")


def _strip_port(value: str) -> str:
    """'203.0.113.9:51234' -> '203.0.113.9', '[2001:db8::1]:443' -> '2001:db8::1'
    (logs such as OfficeActivity's ClientIP include the source port)."""
    m = _IP_PORT_RE.match(value)
    return (m.group(1) or m.group(2)) if m else value


def _typed_from_field(key: str, value: str) -> "Entity | None":
    value = (value or "").strip()
    if not value:
        return None
    k = key.lower()
    if k in FIELD_ENTITY_TYPES:
        etype = FIELD_ENTITY_TYPES[k]
        if etype is None:
            return None
        if etype == EntityType.USER and _EMAIL_RE.fullmatch(value):
            etype = EntityType.EMAIL
        if etype == EntityType.IP:
            value = _strip_port(value)
        return Entity(etype, value, key)
    if any(h in k for h in ("sha256", "sha1", "md5", "hash")) and _HASH_RE.fullmatch(value):
        return Entity(EntityType.HASH, value.lower(), key)
    if k.endswith("_ip") or k.endswith("ip_address") or k in ("ip", "ipaddress", "client_ip"):
        found = detect_entity(_strip_port(value), key)
        return found if found and found.type == EntityType.IP else None
    if "email" in k or k.endswith("upn") or "userprincipalname" in k:
        return Entity(EntityType.EMAIL, value, key) if _EMAIL_RE.fullmatch(value) else None
    if k.endswith("user") or k.endswith("username") or k.endswith("account"):
        return Entity(EntityType.EMAIL if _EMAIL_RE.fullmatch(value) else EntityType.USER, value, key)
    if k.endswith("host") or k.endswith("hostname") or k.endswith("asset") or k.endswith("device") or k.endswith("computer"):
        return Entity(EntityType.HOST, value, key)
    if k.endswith("url"):
        return Entity(EntityType.URL, value, key)
    found = detect_entity(value, key)
    # Free-form values (command lines, descriptions) shouldn't become a
    # guessed user/host just because they're one word.
    if found and found.type in (EntityType.USER, EntityType.HOST):
        return None
    return found
