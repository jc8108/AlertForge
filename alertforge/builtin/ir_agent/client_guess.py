"""Best guess at which client an entity belongs to, for Send to Investigate.

Nothing here talks to Rapid7 - the guess comes from what AlertForge already
knows locally:

  * Search history (plugin_data/investigate/client_history.json): for every
    finished search, the client, the entity searched and every user, email,
    host and IP found in that client's logs. Existing reports are read once
    to start it off. An entity seen for only one client is strong evidence;
    one seen for several (a Microsoft IP, say) counts for less.
  * Domains, NetBIOS domains (CONTOSO\\jdoe) and hostname prefixes learned
    from that history.
  * The client's own name appearing in an email domain, a host name or a
    DOMAIN\\user prefix (stellarliving.com -> "Stellar Living").
  * Only when the value itself gives no clear answer: the alert parsed in
    Workspace (its user's domain, say), at lower weight.

The result is a ranked list with a plain-English reason for each client, so
the analyst can see why a client was picked and correct it.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

MAX_ENTITIES_PER_CLIENT = 5000
MIN_SCORE = 25          # below this, no guess is made
CONTEXT_WEIGHT = 0.4    # evidence from the Workspace log counts for less

# Shared providers - never evidence for a particular client.
COMMON_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
    "icloud.com", "me.com", "aol.com", "protonmail.com", "proton.me", "microsoft.com", "office.com",
    "office365.com", "google.com", "amazonaws.com", "onmicrosoft.com", "local", "localdomain", "lan",
}
# Words in client names too generic to match on their own.
GENERIC_WORDS = {
    "inc", "llc", "ltd", "corp", "corporation", "company", "group", "the", "and", "services", "service",
    "solutions", "systems", "international", "global", "holdings", "partners", "associates", "consulting",
    "health", "healthcare", "medical", "capital", "management", "technologies", "technology", "tech",
    "enterprises", "industries", "law", "legal", "firm", "bank", "trust", "foundation", "network",
}

_EMAIL_RE = re.compile(r"^[^@\s]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})$")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$|^[0-9A-Fa-f:]+:[0-9A-Fa-f:]*$")


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---- what a value tells us ----

def value_clues(value: str) -> dict:
    """Break a value into the parts that can point at a client."""
    v = (value or "").strip().lower()
    clues = {"value": v, "domain": "", "netbios": "", "host_prefix": "", "host_suffix": "", "labels": []}
    if not v:
        return clues
    m = _EMAIL_RE.match(v)
    if m:
        clues["domain"] = m.group(1)
    elif "\\" in v:
        clues["netbios"] = v.split("\\", 1)[0]
    elif not _IP_RE.match(v):
        # A host or domain: ws-0142.contoso.local -> domain ws-0142.contoso.local,
        # suffix contoso.local, host prefix "ws"; contoso.com -> domain contoso.com.
        first, _, rest = v.partition(".")
        if rest:
            clues["domain"] = v
            if "." in rest:
                clues["host_suffix"] = rest
        m = re.match(r"^([a-z]{3,})(?=[-_\d])", first)
        if m:
            clues["host_prefix"] = m.group(1)
        elif not rest:
            clues["labels"].append(first)       # a bare host name like jkrsi01
    for part in (clues["domain"], clues["host_suffix"]):
        if part:
            clues["labels"] += [lab for lab in part.split(".")[:-1] if lab]
    if clues["netbios"]:
        clues["labels"].append(clues["netbios"])
    if clues["host_prefix"]:
        clues["labels"].append(clues["host_prefix"])
    return clues


# ---- search history ----

class ClientHistory:
    """Per-client record of entities seen in past searches."""

    def __init__(self, path: str):
        self.path = path
        self.data = {"version": 1, "clients": {}, "scanned_reports": []}
        try:
            with open(path, encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict) and isinstance(loaded.get("clients"), dict):
                self.data.update(loaded)
        except (OSError, ValueError):
            pass

    @property
    def exists(self) -> bool:
        return os.path.isfile(self.path)

    def save(self) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)

    def record(self, org_id: str, name: str, values, when: str | None = None) -> None:
        """Remember that `values` (strings) were seen in a search of this client."""
        when = when or _now()
        c = self.data["clients"].setdefault(org_id, {"name": name, "entities": {}})
        c["name"] = name
        ents = c["entities"]
        for v in values:
            v = (v or "").strip().lower()
            if v and len(v) <= 300 and (v not in ents or ents[v] < when):
                ents[v] = when
        if len(ents) > MAX_ENTITIES_PER_CLIENT:
            keep = sorted(ents.items(), key=lambda kv: kv[1], reverse=True)[:MAX_ENTITIES_PER_CLIENT]
            c["entities"] = dict(keep)

    def learned(self) -> dict:
        """org_id -> {"entities", "domains", "netbios", "host_prefixes"} derived from history."""
        out = {}
        for org_id, c in self.data["clients"].items():
            sets = {"entities": set(c.get("entities", {})), "domains": set(), "netbios": set(), "host_prefixes": set()}
            for v in sets["entities"]:
                cl = value_clues(v)
                for d in (cl["domain"], cl["host_suffix"]):
                    if d and d not in COMMON_DOMAINS:
                        sets["domains"].add(d)
                if cl["netbios"]:
                    sets["netbios"].add(cl["netbios"])
                if cl["host_prefix"]:
                    sets["host_prefixes"].add(cl["host_prefix"])
            out[org_id] = sets
        return out

    def scan_reports(self, folder: str, clients: list) -> int:
        """Learn from report files not read before. Returns how many were read."""
        by_name = {c["name"]: c for c in clients}
        scanned = set(self.data.get("scanned_reports", []))
        count = 0
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            return 0
        for fname in names:
            if not fname.endswith(".html") or fname.endswith("_client.html") or fname in scanned:
                continue
            path = os.path.join(folder, fname)
            parsed = read_report_entities(path)
            scanned.add(fname)
            if parsed is None:
                continue
            client_name, entity, values = parsed
            client = by_name.get(client_name)
            if client is None:
                continue
            when = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).isoformat(timespec="seconds")
            self.record(client["org_id"], client["name"], searched_and_found(entity, values), when)
            count += 1
        self.data["scanned_reports"] = sorted(scanned)
        return count


def searched_and_found(entity: str, found_values) -> list:
    """The values to remember for a search: everything found, plus the
    searched entity only if the search actually found it in that client's
    logs - a search run under the wrong client teaches nothing."""
    found = [v for v in found_values if v]
    e = (entity or "").strip().lower()
    if e and any(e in v.lower() for v in found):
        found.append(entity)
    return found


_SUBTITLE_RE = re.compile(r'<div class="subtitle">(.*?) &middot; (.*?) \([^)]*\)</div>')
_ROW_VALUE_RE = re.compile(r"<tr><td>([^<]{1,300})</td><td>\d")


def read_report_entities(path: str):
    """(client name, searched entity, [entity values]) from a full report, or
    None. Reads only up to the entity tables (the top of the file), so even
    very large old reports are cheap."""
    import html as _html
    client = entity = None
    values = []
    in_entities = False
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if client is None:
                    m = _SUBTITLE_RE.search(line)
                    if m:
                        client, entity = _html.unescape(m.group(1)), _html.unescape(m.group(2))
                if 'id="entities"' in line:
                    in_entities = True
                elif in_entities and 'id="sources"' in line:
                    break
                if in_entities:
                    values += [_html.unescape(v) for v in _ROW_VALUE_RE.findall(line)]
    except OSError:
        return None
    if not client or not entity:
        return None
    return client, entity, values


# ---- the guess ----

def guess_client(value: str, clients: list, learned: dict, context_values=()) -> list:
    """[(score, client, reasons)] best first, only clients with some evidence.

    `clients` are the configured clients ({"name", "org_id", ...});
    `learned` comes from ClientHistory.learned(); `context_values` are other
    values from the alert in Workspace (weighted lower)."""
    scores = {c["org_id"]: [0.0, []] for c in clients}
    owners = {}   # (kind, item) -> org_ids that have it, for spreading shared evidence
    for org_id, sets in learned.items():
        for kind in ("entities", "domains", "netbios", "host_prefixes"):
            for item in sets[kind]:
                owners.setdefault((kind, item), set()).add(org_id)

    def add(org_id, points, reason):
        if org_id in scores and points > 0:
            scores[org_id][0] += points
            if reason not in scores[org_id][1]:
                scores[org_id][1].append(reason)

    def score_value(v, weight, whose):
        cl = value_clues(v)
        if not cl["value"]:
            return
        hits = owners.get(("entities", cl["value"]), set())
        for org_id in hits:
            add(org_id, weight * 100 / len(hits), f"{whose}{v} was seen in a past search")
        for kind, item, label in (("domains", cl["domain"], "domain"), ("domains", cl["host_suffix"], "domain"),
                                  ("netbios", cl["netbios"], "Windows domain"),
                                  ("host_prefixes", cl["host_prefix"], "host name prefix")):
            if not item or (kind == "domains" and item in COMMON_DOMAINS):
                continue
            hits = owners.get((kind, item), set())
            for org_id in hits:
                add(org_id, weight * (60 if kind != "host_prefixes" else 40) / len(hits),
                    f"{whose}{label} {item} was seen in past searches")
        if cl["domain"] in COMMON_DOMAINS:
            return
        joined = "".join(cl["labels"])
        for c in clients:
            full = _norm(c["name"])
            if len(full) >= 4 and any(full in _norm(lab) for lab in cl["labels"]):
                add(c["org_id"], weight * 45, f'"{c["name"]}" matches {whose}{v}')
                continue
            words = [w for w in re.findall(r"[a-z0-9]+", c["name"].lower())
                     if len(w) >= 4 and w not in GENERIC_WORDS]
            if words and joined and any(w in joined for w in words):
                add(c["org_id"], weight * 25, f'part of "{c["name"]}" matches {whose}{v}')

    score_value(value, 1.0, "")
    # The Workspace alert only helps when the value itself doesn't settle
    # it - it never outweighs direct evidence about the value.
    if max((sc[0] for sc in scores.values()), default=0) < MIN_SCORE:
        for cv in context_values:
            if cv and cv.strip().lower() != (value or "").strip().lower():
                score_value(cv, CONTEXT_WEIGHT, "the Workspace alert's ")

    ranked = [(round(s, 1), c, scores[c["org_id"]][1]) for c in clients
              for s in [scores[c["org_id"]][0]] if s > 0]
    ranked.sort(key=lambda t: (-t[0], t[1]["name"].lower()))
    return ranked


def best_guess(ranked: list):
    """(client, reason text) when the top score is convincing, else (None, why not)."""
    if not ranked or ranked[0][0] < MIN_SCORE:
        return None, "no past searches or client names match it"
    score, client, reasons = ranked[0]
    if len(ranked) > 1 and ranked[1][0] >= score:
        tied = [c["name"] for s, c, _r in ranked if s >= score]
        return None, "it matches " + " and ".join(tied) + " equally"
    text = reasons[0]
    if len(ranked) > 1 and ranked[1][0] >= 0.8 * score:
        text += f"; {ranked[1][1]['name']} is also possible"
    return client, text
