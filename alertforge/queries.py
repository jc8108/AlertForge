"""Filling query templates from one entity (a user, host, IP, hash...).

Used by the Query tab: send it a value (or type one in) and every query
template that can be filled from that value is listed, ready to copy.

A template says what it needs through its placeholders:

    {user}      the value as given (UPN, DOMAIN\\name or name)
    {username}  just the name: "jdoe" from jdoe@contoso.com or CONTOSO\\jdoe
    {email}     an email address / UPN
    {email_domain}  the part after the @
    {host}      a host name
    {ip}        an IP address
    {hash}      any file hash; {md5} / {sha1} / {sha256} only when it is that kind
    {url}       a full URL
    {domain}    a domain (also taken from a URL's host)
    {value}     the value exactly as given, whatever its type

Field placeholders from older templates (#src_ip, #user, #host,
#process_sha256, ...) are understood too, so existing templates keep
working. A template is shown for an entity when the entity fills at least
one of its placeholders - a host-only query is never shown for an IP. Any
placeholder it can't fill (a second kind of value, or a log field such as
#parent_process) is left in the query and reported, for the analyst to
fill in by hand.

No UI code here, so it is covered by test_plugins.py.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .entities import EntityType

# Placeholder name -> value key. The keys are the names above.
ENTITY_PLACEHOLDERS = (
    "value", "user", "username", "email", "email_domain", "host", "ip",
    "hash", "md5", "sha1", "sha256", "url", "domain",
)

_PLACEHOLDER_RE = re.compile(r"\{(\w+)\}|(?<![\w&])#(\w+)")


def _short_user(value: str) -> str:
    v = value.rsplit("\\", 1)[-1]
    return v.split("@", 1)[0]


def entity_values(etype: str, value: str) -> dict:
    """Every placeholder value that can be derived from one entity."""
    v = (value or "").strip()
    if not v:
        return {}
    out = _typed_values(etype, v)
    out["value"] = out.get("url") or out.get("domain") or v
    return out


def _typed_values(etype: str, v: str) -> dict:
    if etype == EntityType.IP:
        return {"ip": v}
    if etype == EntityType.USER:
        out = {"user": v, "username": _short_user(v)}
        if "@" in v:
            out["email"] = v
            out["email_domain"] = v.rsplit("@", 1)[1]
        return out
    if etype == EntityType.EMAIL:
        return {"email": v, "user": v, "username": _short_user(v),
                "email_domain": v.rsplit("@", 1)[1] if "@" in v else ""}
    if etype == EntityType.HOST:
        return {"host": v}
    if etype == EntityType.HASH:
        h = v.lower()
        out = {"hash": h}
        kind = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(h))
        if kind:
            out[kind] = h
        return out
    if etype == EntityType.URL:
        url = re.sub(r"^hxxp", "http", v, flags=re.IGNORECASE).replace("[.]", ".")
        out = {"url": url}
        host = urlsplit(url).hostname or ""
        if host:
            out["domain"] = host.lower()
        return out
    if etype == EntityType.DOMAIN:
        return {"domain": v.lower().replace("[.]", ".")}
    return {}


def placeholder_key(name: str):
    """Which entity value a placeholder name refers to, or None if it
    isn't an entity placeholder (e.g. #result, #event_type)."""
    k = name.lower()
    if k in ENTITY_PLACEHOLDERS:
        return k
    for kind in ("sha256", "sha1", "md5"):
        if kind in k:
            return kind
    if "hash" in k:
        return "hash"
    if k.endswith("_ip") or k in ("ipaddress", "ip_address", "client_ip", "clientip"):
        return "ip"
    if "email" in k or k.endswith("upn") or k == "userprincipalname" or k in ("sender", "recipient"):
        return "email"
    if k.endswith("user") or k.endswith("username") or k.endswith("account"):
        return "user"
    if k.endswith("host") or k.endswith("hostname") or k.endswith("asset") or k.endswith("device") \
            or k.endswith("computer") or k == "devicename":
        return "host"
    if k.endswith("url"):
        return "url"
    if k.endswith("domain"):
        return "domain"
    return None


_NUMBER_RE = re.compile(r"-?\d+(?:\.\d+)?")


def _escape(value: str, quote: str) -> str:
    return value.replace("\\", "\\\\").replace(quote, "\\" + quote)


def fill_query_parts(body: str, values: dict):
    """Fill what can be filled from one entity's values.

    Returns (filled_query, used, missing): `used` counts placeholders that
    were filled; `missing` lists the ones left as written ({ip},
    #process_pid...) in order, each once. A #tag only counts as a
    placeholder when it starts with a letter, so "#1234" in a comment is
    just text.

    A value placed straight after a quote is escaped for that quote, so
    CONTOSO\\jdoe inside "..." stays a valid KQL / LEQL string. A
    placeholder written without quotes (where(account=#account)) gets
    double quotes added unless the value is a number.
    """
    body = body or ""
    used = 0
    missing = []

    def sub(m):
        nonlocal used
        brace, tag = m.group(1), m.group(2)
        if tag is not None and not tag[0].isalpha():
            return m.group(0)
        key = placeholder_key(brace or tag)
        if key is None or not values.get(key):
            if m.group(0) not in missing:
                missing.append(m.group(0))
            return m.group(0)
        used += 1
        val = str(values[key])
        before = body[m.start() - 1] if m.start() > 0 else ""
        after = body[m.end()] if m.end() < len(body) else ""
        if before in ('"', "'"):
            return _escape(val, before)
        # A placeholder standing on its own (after =, (, a comma or a space)
        # with no quotes around it - e.g. where(account=#account) - gets
        # them added, so a value with spaces or symbols stays one value.
        # Numbers, and placeholders that are part of a bigger token (a
        # path, a /regex/, #host.contoso.com), are left as they are.
        if (before == "" or before.isspace() or before in "=(,[!<>~") \
                and (after == "" or after.isspace() or after in "),]") \
                and not _NUMBER_RE.fullmatch(val):
            return '"' + _escape(val, '"') + '"'
        return val

    return _PLACEHOLDER_RE.sub(sub, body), used, missing


def fill_query(body: str, values: dict, other_fields=()):
    """The filled query, or None unless every placeholder in it was filled
    from these values (and it had at least one). `other_fields` is
    accepted for compatibility and no longer needed."""
    filled, used, missing = fill_query_parts(body, values)
    return filled if used and not missing else None


def queries_for_entity(templates, etype: str, value: str, other_fields=()):
    """[(template, filled_query, missing)] for every template the entity
    fills at least one placeholder of, in the order given. `missing` lists
    placeholders it couldn't fill (another kind of value, or a log field
    like #parent_process) - left in the query for the analyst to fill."""
    values = entity_values(etype, value)
    out = []
    for t in templates:
        filled, used, missing = fill_query_parts(t.get("body", ""), values)
        if used:
            out.append((t, filled, missing))
    return out


# --- One query for several values (an entity table's IPs, a list of users) ---

_PH = r"(?:\{\w+\}|(?<![\w&])#[A-Za-z]\w*)"
_COMPARISON_RE = re.compile(
    r"(?P<field>[A-Za-z_][\w.]*(?:\([^()\"'\n]*\))?)(?P<sp1>\s*)"
    r"(?P<op>==|=~|!=|!~|=|\bhas_cs\b|\bhas\b|\bcontains_cs\b|\bcontains\b|\bstartswith\b|\bendswith\b"
    r"|\bICONTAINS\b|\bCONTAINS\b|\bSTARTS-WITH\b|\bENDS-WITH\b)(?P<sp2>\s*)"
    r"(?:(?P<q>[\"'])(?P<pre>[^\"'\n{#]*)(?P<ph>" + _PH + r")(?P<post>[^\"'\n{#]*)(?P=q)"
    r"|(?P<bare>" + _PH + r")(?=[\s),\]]|$))",
    re.IGNORECASE)
_KQL_LIST_OPS = {"==": "in", "=~": "in~", "!=": "!in", "!~": "!in~", "has": "has_any"}


def _ph_name(token):
    return token[1:-1] if token.startswith("{") else token[1:]


def entity_values_multi(etype: str, values) -> dict:
    """Placeholder -> [value, ...] for several values of one kind, each
    derived value once, in the order given."""
    out = {}
    for v in values:
        for key, val in entity_values(etype, v).items():
            if val and val not in out.setdefault(key, []):
                out[key].append(val)
    return out


def fill_query_multi(body: str, values: dict, syntax: str = "kql"):
    """Like fill_query_parts, but `values` maps each placeholder to a LIST.
    A comparison on a placeholder with several values becomes one test
    over all of them:
        KQL   A == "{ip}"  -> A in ("1.1.1.1", "2.2.2.2")      (=~ -> in~, has -> has_any)
              A startswith "{host}" -> (A startswith "x" or A startswith "y")
        LEQL  a = "{ip}"   -> a IN ["1.1.1.1", "2.2.2.2"]
              a ICONTAINS "{username}" -> (a ICONTAINS "x" OR a ICONTAINS "y")
    A placeholder with one value is filled as usual. One with several
    values that isn't in a comparison it can rewrite is left in place and
    reported missing, like any other placeholder it can't fill.
    Returns (filled_query, used, missing)."""
    body = body or ""
    leql = (syntax or "").lower() == "leql"
    multi = {k: v for k, v in values.items() if len(v) > 1}
    single = {k: v[0] for k, v in values.items() if len(v) == 1}
    used = 0

    def rewrite(m):
        nonlocal used
        token = m.group("ph") or m.group("bare")
        key = placeholder_key(_ph_name(token))
        if key not in multi:
            return m.group(0)
        used += 1
        field, op = m.group("field"), m.group("op")
        q = m.group("q") or '"'
        pre, post = m.group("pre") or "", m.group("post") or ""
        bare_numbers = m.group("bare") and all(_NUMBER_RE.fullmatch(v) for v in multi[key])
        items = [(pre + v + post) if bare_numbers else q + _escape(pre + v + post, q) + q for v in multi[key]]
        negated = op.startswith("!")
        if leql:
            if op == "=":
                return f"{field} IN [{', '.join(items)}]"
            join = " AND " if negated else " OR "
        else:
            listed = _KQL_LIST_OPS.get(op.lower())
            if listed:
                return f"{field} {listed} ({', '.join(items)})"
            join = " and " if negated else " or "
        sp1, sp2 = m.group("sp1"), m.group("sp2")
        expanded = join.join(f"{field}{sp1}{op}{sp2}{it}" for it in items)
        # Already the whole of a (...) - e.g. LEQL where(...) - needs no more brackets.
        if m.start() > 0 and body[m.start() - 1] == "(" and body[m.end():m.end() + 1] == ")":
            return expanded
        return "(" + expanded + ")"

    body = _COMPARISON_RE.sub(rewrite, body)

    if not leql:
        # KQL: search "{value}" -> search "a" or "b"
        def search_sub(m):
            nonlocal used
            key = placeholder_key(_ph_name(m.group(2)))
            if key not in multi:
                return m.group(0)
            used += 1
            return m.group(1) + " or ".join('"' + _escape(v, '"') + '"' for v in multi[key])
        body = re.sub(r'(\bsearch\s+)"(' + _PH + r')"', search_sub, body, flags=re.IGNORECASE)

    filled, used_single, missing = fill_query_parts(body, single)
    return filled, used + used_single, missing


def queries_for_entities(templates, etype: str, values):
    """[(template, filled_query, missing)] for every template that several
    values of one kind (e.g. all the IPs from an alert's entity table)
    fill, with each comparison testing all of them at once."""
    values = list(values)
    vals = entity_values_multi(etype, values)
    if len(values) > 1:
        # Something only one of the values has (one user with an email
        # address among plain names) would make a query that looks like
        # it covers them all but doesn't - leave those out.
        vals = {k: v for k, v in vals.items() if len(v) > 1}
    out = []
    for t in templates:
        filled, used, missing = fill_query_multi(t.get("body", ""), vals, t.get("syntax", "kql"))
        if used:
            out.append((t, filled, missing))
    return out
