"""Shared core logic for the Rapid7 InsightIDR correlation tool.

AlertForge copy: this file came from the standalone IR Agent app and now
runs inside AlertForge's IR Agent plugin (alertforge/builtin/ir_agent). The
plugin points CLIENTS_FILE / CATEGORIES_FILE / REPORTS_DIR at AlertForge's
data folder at startup. This copy is the maintained one going forward.

Used by both investigate.py (CLI) and app.py (web UI) so the query/report
logic exists in exactly one place. No LLM involved -- deterministic only.
"""

import html
import ipaddress
import json
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .rapid7_client import Rapid7Client, detect_region

BASE_DIR = Path(__file__).parent
CLIENTS_FILE = BASE_DIR / "clients.json"
CATEGORIES_FILE = BASE_DIR / "log_categories.json"
ALL_CATEGORY = "all"
REPORTS_DIR = BASE_DIR / "reports"

# Safety cap: how many individual log IDs to include in a single LEQL query.
LOG_ID_BATCH_SIZE = 25

# How many of those batches to run against Rapid7 at the same time. Batches
# are independent searches, so running them in parallel cuts wall-clock time
# roughly by this factor. Kept modest to stay under Rapid7's rate limit -
# Rapid7Client retries 429s with backoff if we do hit it. Set to 1 to get
# the old one-at-a-time behavior back.
MAX_PARALLEL_BATCHES = 4

# How long to reuse a client's list of log sources before asking Rapid7 for
# it again. The list rarely changes, and fetching it is one extra round trip
# at the start of every search. Only lasts while app.py is running (memory
# only - nothing written to disk).
LOG_LIST_CACHE_SECONDS = 60 * 60
_log_list_cache: dict[tuple[str, str], tuple[float, list[dict]]] = {}
_log_list_cache_lock = threading.Lock()

TIME_RANGE_DAYS = {
    "3d": 3,
    "7d": 7,
    "14d": 14,
    "30d": 30,
}


def load_clients_data() -> dict:
    return json.loads(CLIENTS_FILE.read_text(encoding="utf-8"))


def save_clients_data(data: dict) -> None:
    CLIENTS_FILE.write_text(json.dumps(data, indent=2) + "\n")


def get_client_by_org_id(data: dict, org_id: str) -> dict | None:
    for c in data["clients"]:
        if c["org_id"] == org_id:
            return c
    return None


def ensure_region(data: dict, client: dict, log: Callable[[str], None] = lambda msg: None) -> str:
    """Return the client's region, detecting and caching it into clients.json if missing."""
    if client.get("region"):
        return client["region"]

    log(f"No cached region for {client['name']} -- detecting (one-time network probe)...")
    region = detect_region(client["api_key"])
    if not region:
        raise RuntimeError(f"Could not determine a working region for {client['name']}'s key.")

    log(f"Detected region: {region}")
    client["region"] = region
    for c in data["clients"]:
        if c["org_id"] == client["org_id"]:
            c["region"] = region
            break
    save_clients_data(data)
    return region


def detect_region_and_org_id(api_key: str) -> tuple[str | None, str | None]:
    """Best-effort discovery for a brand-new client: which region a key
    belongs to, and its org_id if any investigation data exists to read it
    from. A brand-new org with zero investigations ever will return a region
    but no org_id -- the caller should ask the user to paste it in manually
    (visible in the Rapid7 console) in that case.
    """
    region = detect_region(api_key)
    if not region:
        return None, None

    org_id = None
    try:
        client = Rapid7Client(api_key, region)
        headers = {**client.session.headers, "Accept-version": "investigations-preview"}
        resp = client.session.get(
            client.investigations_url,
            headers=headers,
            params={
                "index": 0,
                "size": 1,
                "start_time": "2020-01-01T00:00:00Z",
                "end_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
            timeout=30,
        )
        if resp.status_code == 200:
            found = resp.json().get("data", [])
            if found:
                org_id = found[0].get("organization_id")
    except Exception:
        pass

    return region, org_id


def add_client(data: dict, name: str, api_key: str, org_id: str, region: str | None = None) -> dict:
    new_client = {"name": name, "api_key": api_key, "org_id": org_id}
    if region:
        new_client["region"] = region
    data["clients"].append(new_client)
    data["clients"].sort(key=lambda c: c["name"].lower())
    save_clients_data(data)
    return new_client


def remove_client(data: dict, org_id: str) -> bool:
    before = len(data["clients"])
    data["clients"] = [c for c in data["clients"] if c["org_id"] != org_id]
    save_clients_data(data)
    return len(data["clients"]) < before


def classify_entity(value: str) -> str:
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value):
        return "hash"
    if "\\" in value:
        return "domain user"
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", value):
        return "IPv4"
    if re.fullmatch(r"[0-9a-fA-F:]{2,}", value) and ":" in value:
        return "IPv6"
    if "@" in value:
        return "email"
    return "hostname/other"


def build_leql_query(entity: str) -> str:
    """Broad text search: match the entity anywhere in the raw log line.

    Confirmed LEQL syntax via live testing against us2.rest.logs.insight.rapid7.com:
    a bare quoted string ("value") is rejected with errorCode 101011 (invalid
    query syntax) -- it must be wrapped in where(...).
    """
    escaped = entity.replace('"', '\\"')
    return f'where("{escaped}")'


# ---- Search categories (see log_categories.json) ----

def load_categories() -> dict:
    """Reads log_categories.json fresh each time, so edits take effect on the
    next search without restarting app.py."""
    with open(CATEGORIES_FILE, encoding="utf-8") as f:
        return json.load(f)


def category_choices(config: dict | None = None) -> list[tuple[str, str]]:
    """[(key, label), ...] for the search form, with All last."""
    config = config or load_categories()
    return [(k, v.get("label", k.title())) for k, v in config["categories"].items()] + [(ALL_CATEGORY, "All")]


def default_categories(entity_type: str, config: dict | None = None) -> list[str]:
    config = config or load_categories()
    return list(config.get("entity_defaults", {}).get(entity_type, [ALL_CATEGORY]))


def normalize_categories(requested: list[str] | None, entity_type: str, config: dict | None = None) -> list[str]:
    """Drops unknown keys; falls back to the entity type's defaults if nothing
    valid was requested. 'all' on its own wins over everything else."""
    config = config or load_categories()
    valid = set(config["categories"]) | {ALL_CATEGORY}
    cats = [c.strip().lower() for c in (requested or []) if c and c.strip().lower() in valid]
    if not cats:
        cats = default_categories(entity_type, config)
    if ALL_CATEGORY in cats:
        return [ALL_CATEGORY]
    return list(dict.fromkeys(cats))


def logset_of(log: dict) -> str:
    return log["logsets_info"][0]["name"] if log.get("logsets_info") else "(unknown logset)"


def is_always_included(logset_name: str, config: dict | None = None) -> bool:
    config = config or load_categories()
    return logset_name.lower() in {n.lower() for n in config.get("always_include", [])}


def select_logs_for_categories(logs: list[dict], categories: list[str], config: dict | None = None) -> tuple[list[dict], dict]:
    """Picks which of a client's logs to search for the chosen categories.

    Returns (selected_logs, info) where info describes the selection for the
    report header: category labels, log sets searched (with log counts) and
    log sets this client has but that weren't searched.
    """
    config = config or load_categories()
    labels = {k: v.get("label", k.title()) for k, v in config["categories"].items()}
    labels[ALL_CATEGORY] = "All"
    always = {n.lower() for n in config.get("always_include", [])}

    if ALL_CATEGORY in categories:
        wanted = None
    else:
        wanted = {n.lower() for c in categories for n in config["categories"][c].get("logsets", [])} | always

    selected, searched, skipped = [], {}, {}
    for log in logs:
        name = logset_of(log)
        if wanted is None or name.lower() in wanted:
            selected.append(log)
            searched[name] = searched.get(name, 0) + 1
        else:
            skipped[name] = skipped.get(name, 0) + 1

    info = {
        "categories": categories,
        "category_labels": [labels.get(c, c) for c in categories],
        "always_include": sorted(n for n in searched if n.lower() in always),
        "logsets_searched": searched,
        "logsets_skipped": skipped,
    }
    return selected, info


def event_ts(ev: dict) -> str:
    """ISO-8601 UTC time of an event. Rapid7's `timestamps.custom` is
    missing on some events (e.g. some sign-ins), so fall back to the
    event's epoch-millisecond `timestamp`."""
    ts = (ev.get("timestamps") or {}).get("custom")
    if ts:
        return ts
    raw = ev.get("timestamp")
    if isinstance(raw, (int, float)) and raw > 0:
        dt = datetime.fromtimestamp(raw / 1000, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    return ""


# Most raw events the full report embeds. The raw JSON is ~90% of a big
# report's size (one 56k-event search produced a 486 MB file); the
# Chronological Timeline still lists every event.
RAW_EVENT_LIMIT = 2000


class SearchCancelled(Exception):
    """Raised by run_correlation when its cancel_event is set."""


def chunked(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i : i + size]


def get_log_info_cached(client: Rapid7Client, log: Callable[[str], None] = lambda msg: None) -> list[dict]:
    """client.get_log_info(), reusing a recent result for the same key/region.

    See LOG_LIST_CACHE_SECONDS. Keyed on the API key (in memory only) so two
    clients never share a cached list.
    """
    cache_key = (client.api_key, client.region)
    now = time.monotonic()
    with _log_list_cache_lock:
        cached = _log_list_cache.get(cache_key)
    if cached and now - cached[0] < LOG_LIST_CACHE_SECONDS:
        age_min = int((now - cached[0]) // 60)
        log(f"Using cached list of log sources (fetched {age_min} min ago).")
        return cached[1]
    logs = client.get_log_info()
    with _log_list_cache_lock:
        _log_list_cache[cache_key] = (now, logs)
    return logs


def run_correlation(
    client: Rapid7Client,
    entity: str,
    start: datetime,
    end: datetime,
    log: Callable[[str], None] = lambda msg: None,
    categories: list[str] | None = None,
    search_info: dict | None = None,
    cancel_event: "threading.Event | None" = None,
) -> list[dict]:
    """Searches the client's logs for `entity`.

    `categories` (see log_categories.json) limits which log sets are
    searched; None means the defaults for the entity's type. If
    `search_info` is a dict, it's filled in with what was searched (for
    build_report_html's header). Setting `cancel_event` stops the search:
    batches not yet started are skipped and SearchCancelled is raised.
    """
    search_started = time.monotonic()
    config = load_categories()
    categories = normalize_categories(categories, classify_entity(entity), config)
    log("Enumerating log sources...")
    logs = get_log_info_cached(client, log=log)
    if not logs:
        log("No log sources visible to this key.")
        return []
    log(f"Log source list ready in {time.monotonic() - search_started:.1f}s.")

    total_logs = len(logs)
    logs, info = select_logs_for_categories(logs, categories, config)
    if search_info is not None:
        search_info.update(info)
    log(f"Category: {', '.join(info['category_labels'])} -- searching {len(logs)} of {total_logs} log sources "
        f"({len(info['logsets_searched'])} log sets; skipped: {', '.join(sorted(info['logsets_skipped'])) or 'none'}).")
    if not logs:
        log("None of this client's log sources fall in the chosen category.")
        return []

    log_id_to_name = {}
    log_id_to_logset = {}
    for l in logs:
        logset_name = logset_of(l)
        log_id_to_name[l["id"]] = f"{logset_name} / {l.get('name', l['id'])}"
        log_id_to_logset[l["id"]] = logset_name

    log_ids = list(log_id_to_name.keys())
    log(f"Searching for: {entity!r}")

    query = build_leql_query(entity)
    start_ms = int(start.timestamp() * 1000)
    end_ms = int(end.timestamp() * 1000)

    batches = list(chunked(log_ids, LOG_ID_BATCH_SIZE))
    workers = max(1, min(MAX_PARALLEL_BATCHES, len(batches)))
    log(f"Running {len(batches)} batch(es), up to {workers} at a time...")

    def run_batch(batch_num: int, batch: list[str]) -> tuple[list[dict], float]:
        if cancel_event is not None and cancel_event.is_set():
            raise SearchCancelled()
        batch_started = time.monotonic()
        events = client.query_events(batch, query, start_ms, end_ms)
        return events, time.monotonic() - batch_started

    all_events: list[dict] = []
    batch_seconds: list[float] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(run_batch, batch_num, batch): (batch_num, batch)
            for batch_num, batch in enumerate(batches, 1)
        }
        for future in as_completed(futures):
            batch_num, batch = futures[future]
            try:
                events, seconds = future.result()
            except SearchCancelled:
                continue
            except Exception as e:
                log(f"Batch {batch_num}/{len(batches)} failed: {e}")
                continue
            batch_seconds.append(seconds)
            log(f"Batch {batch_num}/{len(batches)} done in {seconds:.1f}s "
                f"({len(batch)} log sources, {len(events)} events).")
            for ev in events:
                ev["_log_name"] = log_id_to_name.get(ev.get("log_id", ""), ev.get("log_id", "unknown"))
                ev["_logset"] = log_id_to_logset.get(ev.get("log_id", ""), "(unknown logset)")
            all_events.extend(events)

    if cancel_event is not None and cancel_event.is_set():
        log("Search cancelled.")
        raise SearchCancelled()

    def sort_key(ev: dict):
        return event_ts(ev)

    all_events.sort(key=sort_key)
    total = time.monotonic() - search_started
    if batch_seconds:
        log(f"Search finished in {total:.1f}s: {len(all_events)} events. "
            f"Batches took {sum(batch_seconds):.1f}s combined "
            f"(slowest {max(batch_seconds):.1f}s, average {sum(batch_seconds) / len(batch_seconds):.1f}s).")
    else:
        log(f"Search finished in {total:.1f}s: no batches succeeded.")
    return all_events


IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

IP_FIELD_CANDIDATES = ["source_ip", "source_address", "src_ip", "client_ip", "dest_ip", "destination_ip", "ip_address", "remote_ip"]
HOSTNAME_FIELD_CANDIDATES = ["asset", "hostname", "host", "url_host", "query", "device_hostname", "computer", "computer_name"]
USER_FIELD_CANDIDATES = ["user", "username", "account", "user_name", "principal"]

IGNORE_VALUES = {"", "unknown", "n/a", "null", "none"}

# Confirmed present as top-level fields on real "Ingress Authentication" (Azure
# AD / O365 sign-in) events -- not present on internal Kerberos auth or mail/
# file operation events, since those aren't public-IP-sourced logins.
GEOIP_CITY_FIELD = "geoip_city"
GEOIP_COUNTRY_NAME_FIELD = "geoip_country_name"
GEOIP_COUNTRY_CODE_FIELD = "geoip_country_code"
GEOIP_REGION_FIELD = "geoip_region"


def extract_location(parsed: dict | None) -> dict | None:
    """Pull City/Region/Country out of an event's geoip_* fields, if present.

    `geoip_region` is Rapid7's raw MaxMind subdivision code (numeric for some
    countries, e.g. "11" for a Portuguese district; alpha for others, e.g.
    "CA"), not a normalized state name -- shown as-is rather than guessed at.
    """
    if not parsed:
        return None
    city = parsed.get(GEOIP_CITY_FIELD) or ""
    country = parsed.get(GEOIP_COUNTRY_NAME_FIELD) or parsed.get(GEOIP_COUNTRY_CODE_FIELD) or ""
    region = parsed.get(GEOIP_REGION_FIELD) or ""
    if not city and not country:
        return None
    return {"city": city, "region": region, "country": country}


def _location_label(loc: dict | None) -> str:
    if not loc:
        return ""
    core = ", ".join(p for p in [loc.get("city"), loc.get("country")] if p)
    if loc.get("region"):
        core = f"{core} (region {loc['region']})" if core else f"region {loc['region']}"
    return core


def extract_identifiers(event: dict) -> dict:
    """Best-effort extraction of IPs, hostnames, emails, and user names from one event.

    Most InsightIDR log types put their raw content in `message` as a JSON
    string with source-specific field names; some (e.g. raw DNS packet logs)
    are plain text with no structure at all. We check a set of common field
    names for structured events, and fall back to regex-scanning the raw
    message text for IPs/emails either way so unstructured logs aren't blind
    spots.
    """
    ips: set[str] = set()
    hostnames: set[str] = set()
    emails: set[str] = set()
    users: set[str] = set()

    message = event.get("message", "")
    parsed = None
    if isinstance(message, str):
        try:
            candidate = json.loads(message)
            if isinstance(candidate, dict):
                parsed = candidate
        except (json.JSONDecodeError, TypeError):
            parsed = None

    if parsed:
        for field in IP_FIELD_CANDIDATES:
            v = parsed.get(field)
            if v and str(v).lower() not in IGNORE_VALUES and IPV4_RE.fullmatch(str(v)):
                ips.add(str(v))
        for field in HOSTNAME_FIELD_CANDIDATES:
            v = parsed.get(field)
            if v and str(v).lower() not in IGNORE_VALUES and not IPV4_RE.fullmatch(str(v)):
                hostnames.add(str(v))
        for field in USER_FIELD_CANDIDATES:
            v = parsed.get(field)
            if v and str(v).lower() not in IGNORE_VALUES:
                if EMAIL_RE.fullmatch(str(v)):
                    emails.add(str(v))
                else:
                    users.add(str(v))

    # Addresses found only by scanning the raw text (e.g. every recipient of
    # a message the user opened) are kept separate from addresses in a user/
    # account field, so the report doesn't present thousands of recipients
    # as "accounts involved".
    emails_mentioned: set[str] = set()
    if isinstance(message, str):
        ips.update(IPV4_RE.findall(message))
        emails_mentioned = set(EMAIL_RE.findall(message)) - emails

    return {"ips": ips, "hostnames": hostnames, "emails": emails, "users": users,
            "emails_mentioned": emails_mentioned}


def build_correlation_summary(events: list[dict]) -> dict[str, dict[str, dict]]:
    """Aggregate IPs/hostnames/emails/users across every matching event.

    Each bucket maps the observed value -> {count, first, last, sources}.
    `sources` (the set of distinct log names it was seen in) is the actual
    cross-log-source correlation: an IP/host/email that shows up in multiple
    log sources tied to the searched entity is the connective tissue between
    otherwise separate log streams.
    """
    buckets = {"ips": {}, "hostnames": {}, "emails": {}, "users": {}, "emails_mentioned": {}}

    def record(bucket: dict, key: str, ev: dict) -> None:
        ts = event_ts(ev)
        entry = bucket.setdefault(key, {"count": 0, "first": ts, "last": ts, "sources": set()})
        entry["count"] += 1
        entry["sources"].add(ev["_log_name"])
        if ts:
            if not entry["first"] or ts < entry["first"]:
                entry["first"] = ts
            if not entry["last"] or ts > entry["last"]:
                entry["last"] = ts

    for ev in events:
        ids = extract_identifiers(ev)
        for ip in ids["ips"]:
            record(buckets["ips"], ip, ev)
        for h in ids["hostnames"]:
            record(buckets["hostnames"], h, ev)
        for e in ids["emails"]:
            record(buckets["emails"], e, ev)
        for u in ids["users"]:
            record(buckets["users"], u, ev)
        for e in ids["emails_mentioned"]:
            record(buckets["emails_mentioned"], e, ev)

    # An address that was an account in some events and only mentioned in
    # others counts as an account.
    for e in buckets["emails"]:
        buckets["emails_mentioned"].pop(e, None)

    return buckets


def entity_table_rows_html(bucket: dict[str, dict], location_map: dict[str, str] | None = None) -> str:
    rows = []
    for value, info in sorted(bucket.items(), key=lambda x: -x[1]["count"]):
        source_list = ", ".join(sorted(info["sources"]))
        loc_cell = ""
        if location_map is not None:
            loc_cell = f"<td>{html.escape(location_map.get(value) or '-')}</td>"
        rows.append(
            f"<tr><td>{html.escape(value)}</td><td>{info['count']}</td>"
            f"<td>{len(info['sources'])}</td>"
            f"<td class='ts'>{html.escape(info['first'])}</td><td class='ts'>{html.escape(info['last'])}</td>"
            f"<td class='src-list'>{html.escape(source_list)}</td>{loc_cell}</tr>"
        )
    return "\n".join(rows)


def _parse_event_message(event: dict) -> dict | None:
    """Parse an event's `message` field as JSON if it is one; else None."""
    message = event.get("message", "")
    if not isinstance(message, str):
        return None
    try:
        candidate = json.loads(message)
        return candidate if isinstance(candidate, dict) else None
    except (json.JSONDecodeError, TypeError):
        return None


def classify_event_category(parsed: dict | None) -> str:
    """Categorize an already-parsed event into a coarse behavioral bucket.

    Same field-detection logic as humanize_event, factored out so the
    per-event humanized string and the aggregate behavioral analysis stay
    in sync instead of drifting apart.
    """
    if not parsed:
        return "other"
    # Windows 4648: a process logged on with explicitly supplied credentials
    # (runas, mapped drives, scheduled tasks, lateral movement). These have
    # no logon_type/result, so they'd otherwise fall into "other".
    if str(parsed.get("windows_event_code", "")) == "4648":
        return "explicit_credentials"
    source_json = parsed.get("source_json") if isinstance(parsed.get("source_json"), dict) else {}
    workload = (source_json.get("Workload") or "").lower()

    if "logon_type" in parsed and "result" in parsed:
        return "authentication"
    # Azure AD sign-in events (Ingress Authentication log set) carry
    # service=="o365" and Workload=="AzureActiveDirectory" but are identity
    # events, not mail/file operations -- must be checked before the
    # generic o365 email/file bucket below or they get miscounted as email.
    if workload == "azureactivedirectory":
        return "authentication"
    if parsed.get("service") == "o365" or "Workload" in source_json:
        action = (parsed.get("action") or source_json.get("Operation") or "").lower()
        if workload == "sharepoint" or "file" in action:
            return "file_sharepoint"
        return "email_mail"
    if "query" in parsed:
        return "dns"
    if "url" in parsed or "url_host" in parsed:
        return "web_proxy"
    return "other"


def humanize_event(event: dict) -> str:
    """Produce a short, human-readable one-line summary of an event instead of raw JSON.

    Field names below come from real event samples pulled from this org's
    Asset Authentication and Cloud Service Activity (Office 365) log sets --
    not guessed from generic documentation. Falls back progressively for
    event shapes not specifically handled.
    """
    parsed = _parse_event_message(event)

    if not parsed:
        message = event.get("message", "")
        text = message if isinstance(message, str) else str(message)
        return text[:200] + ("..." if len(text) > 200 else "")

    source_json = parsed.get("source_json") if isinstance(parsed.get("source_json"), dict) else {}
    workload = (source_json.get("Workload") or "").lower()

    location = extract_location(parsed)
    location_suffix = f" [Location: {_location_label(location)}]" if location else ""

    # --- Authentication events (Asset Authentication log set -- Kerberos/NTLM) ---
    if "logon_type" in parsed and "result" in parsed:
        actor = parsed.get("destination_user") or parsed.get("destination_account") or "unknown user"
        account = parsed.get("destination_account")
        actor_label = f"{actor} ({account})" if account and account != actor else actor
        dest_asset = parsed.get("destination_asset", "unknown asset")
        src_addr = parsed.get("source_asset_address", "unknown source")
        service = parsed.get("service", "")
        logon_type = parsed.get("logon_type", "")
        result = parsed.get("result", "")
        via = " via " + "/".join(p for p in [service, logon_type] if p) if (service or logon_type) else ""
        return f"{actor_label} authenticated to {dest_asset}{via} from {src_addr} -- {result}{location_suffix}"

    # --- Azure AD / O365 sign-in events (Ingress Authentication log set) ---
    if workload == "azureactivedirectory":
        actor = parsed.get("user") or parsed.get("account") or source_json.get("UserId") or "unknown user"
        src_ip = parsed.get("source_ip") or source_json.get("ClientIP") or "unknown source"
        result = parsed.get("result", "")
        svc = parsed.get("service", "o365")
        return f"{actor} authenticated via Azure AD ({svc}) from {src_ip} -- {result}{location_suffix}"

    # --- Office 365 / cloud service activity (mail/file operations) ---
    if parsed.get("service") == "o365" or "Workload" in source_json:
        actor = parsed.get("source_user") or parsed.get("source_account") or source_json.get("UserId", "unknown user")
        action = parsed.get("action") or source_json.get("Operation", "activity")
        workload_raw = source_json.get("Workload", "")
        client_ip = source_json.get("ClientIPAddress", "")

        subjects: list[str] = []
        for folder in source_json.get("Folders", []) or []:
            for item in folder.get("FolderItems", []) or []:
                subj = item.get("Subject")
                if subj:
                    subjects.append(subj)
        subjects = list(dict.fromkeys(subjects))

        file_name = source_json.get("SourceFileName") or source_json.get("SourceRelativeUrl") or source_json.get("ObjectId")

        detail = ""
        if subjects:
            shown = subjects[:3]
            more = f" (+{len(subjects) - 3} more)" if len(subjects) > 3 else ""
            detail = f" -- subject(s): {', '.join(shown)}{more}"
        elif file_name:
            detail = f" -- file: {file_name}"

        workload_label = f" in {workload_raw}" if workload_raw else ""
        ip_label = f" (from {client_ip})" if client_ip else ""
        return f"{actor} performed '{action}'{workload_label}{detail}{ip_label}{location_suffix}"

    # --- DNS query ---
    if "query" in parsed:
        who = parsed.get("asset") or parsed.get("user") or parsed.get("source_address", "unknown host")
        return f"{who} made a DNS query for {parsed['query']} ({parsed.get('query_type', '')}){location_suffix}"

    # --- Web proxy activity ---
    if "url" in parsed or "url_host" in parsed:
        who = parsed.get("user") or parsed.get("asset") or parsed.get("source_ip", "unknown host")
        url = parsed.get("url") or parsed.get("url_host")
        return f"{who} accessed {url} (from {parsed.get('source_ip', 'unknown IP')}){location_suffix}"

    # --- Generic fallback: build from whatever identity/action-ish fields exist ---
    bits = [f"{key}={parsed[key]}" for key in ("user", "asset", "action", "source_ip", "source_address") if parsed.get(key)]
    if bits:
        return ", ".join(bits) + location_suffix

    raw = json.dumps(parsed)
    return raw[:200] + ("..." if len(raw) > 200 else "")


SECURITY_SUBJECT_KEYWORDS = (
    "password", "security alert", "mfa", "multi-factor", "reset", "verify your",
    "incident", "suspicious sign-in", "unusual activity", "new device", "sign-in from",
)

DELETE_ACTIONS = {"softdelete", "harddelete", "movetodeleteditems", "delete"}


def _known(*values) -> str:
    """First value that's actually set (Rapid7 uses "unknown" for blanks)."""
    for v in values:
        if v and str(v).lower() not in IGNORE_VALUES:
            return str(v)
    return ""


def build_behavioral_summary(events: list[dict]) -> dict:
    """One pass over the matched events, extracting the same kind of facts an
    analyst would note by hand: who authenticated from where and when, what
    mail/file operations happened and on what, DNS/proxy destinations, and a
    few counts used for deviation checks (IP diversity per account, security-
    themed email deletions, activity concentration).
    """
    from collections import Counter, defaultdict

    category_counts: Counter = Counter()
    auth_records: list[dict] = []
    explicit_cred_records: list[dict] = []
    mail_action_counts: Counter = Counter()
    mail_deleted_security_subjects: list[str] = []
    file_actions: Counter = Counter()
    dns_queries: Counter = Counter()
    proxy_hosts: Counter = Counter()
    actor_to_ips: dict[str, set] = defaultdict(set)
    actor_to_dest_assets: dict[str, set] = defaultdict(set)
    actor_to_locations: dict[str, set] = defaultdict(set)
    actor_to_regions: dict[str, set] = defaultdict(set)
    uncategorized_by_source: Counter = Counter()
    location_counts: Counter = Counter()
    location_regions: dict[tuple, str] = {}
    hour_buckets: Counter = Counter()

    for ev in events:
        parsed = _parse_event_message(ev)
        category = classify_event_category(parsed)
        category_counts[category] += 1
        if category == "other":
            uncategorized_by_source[ev.get("_log_name", "unknown")] += 1

        ts = event_ts(ev)
        if ts:
            hour_buckets[ts[:13]] += 1  # "YYYY-MM-DDTHH"

        if not parsed:
            continue
        source_json = parsed.get("source_json") if isinstance(parsed.get("source_json"), dict) else {}

        if category == "authentication":
            if "logon_type" in parsed:
                # Kerberos/NTLM internal auth (Asset Authentication log set)
                actor = parsed.get("destination_user") or parsed.get("destination_account") or "unknown"
                src_ip = parsed.get("source_asset_address") or ""
                dest_asset = parsed.get("destination_asset") or ""
            else:
                # Azure AD / O365 sign-in (Ingress Authentication log set)
                actor = parsed.get("user") or parsed.get("account") or source_json.get("UserId") or "unknown"
                src_ip = parsed.get("source_ip") or source_json.get("ClientIP") or ""
                dest_asset = parsed.get("service") or "o365"
            result = parsed.get("result") or ""
            # Internal (Kerberos/NTLM) logons sometimes carry a machine name
            # in the "source address" field instead of an IP. Keep those as
            # source hosts so they aren't counted as extra IP addresses.
            src_host = ""
            if src_ip and not _is_ip(src_ip):
                src_host, src_ip = src_ip, ""
            auth_records.append({"ts": ts, "actor": actor, "src_ip": src_ip, "src_host": src_host,
                                 "dest_asset": dest_asset, "result": result})
            if src_ip:
                actor_to_ips[actor].add(src_ip)
            if dest_asset:
                actor_to_dest_assets[actor].add(dest_asset)

            loc = extract_location(parsed)
            if loc:
                key = (loc["city"] or "?", loc["country"] or "?")
                location_counts[key] += 1
                if loc.get("region"):
                    location_regions[key] = loc["region"]
                actor_to_locations[actor].add(key)
                actor_to_regions[actor].add((loc["region"] or "?", loc["country"] or "?"))

        elif category == "explicit_credentials":
            explicit_cred_records.append({
                "ts": ts,
                "actor": parsed.get("destination_user") or parsed.get("destination_account") or "unknown",
                "process": parsed.get("service") or "",
                "source_asset": _known(parsed.get("source_asset"), parsed.get("source_asset_address")),
                "dest_asset": _known(parsed.get("destination_asset"), parsed.get("destination_asset_address")),
            })

        elif category == "email_mail":
            action = parsed.get("action") or source_json.get("Operation") or "activity"
            mail_action_counts[action] += 1
            if action.lower() in DELETE_ACTIONS:
                for folder in source_json.get("Folders", []) or []:
                    for item in folder.get("FolderItems", []) or []:
                        subj = item.get("Subject") or ""
                        if any(k in subj.lower() for k in SECURITY_SUBJECT_KEYWORDS):
                            mail_deleted_security_subjects.append(subj)

        elif category == "file_sharepoint":
            action = parsed.get("action") or source_json.get("Operation") or "activity"
            file_actions[action] += 1

        elif category == "dns":
            q = parsed.get("query")
            if q:
                dns_queries[q] += 1

        elif category == "web_proxy":
            h = parsed.get("url_host") or parsed.get("url") or ""
            if h:
                proxy_hosts[h] += 1

    return {
        "category_counts": category_counts,
        "auth_records": auth_records,
        "explicit_cred_records": explicit_cred_records,
        "mail_action_counts": mail_action_counts,
        "mail_deleted_security_subjects": mail_deleted_security_subjects,
        "file_actions": file_actions,
        "dns_queries": dns_queries,
        "proxy_hosts": proxy_hosts,
        "actor_to_ips": actor_to_ips,
        "actor_to_dest_assets": actor_to_dest_assets,
        "actor_to_locations": actor_to_locations,
        "actor_to_regions": actor_to_regions,
        "uncategorized_by_source": uncategorized_by_source,
        "location_counts": location_counts,
        "location_regions": location_regions,
        "hour_buckets": hour_buckets,
    }


def event_logset(ev: dict) -> str:
    """The event's log set name (falls back to parsing _log_name for
    reports produced before _logset was recorded)."""
    return ev.get("_logset") or ev.get("_log_name", "").split(" / ", 1)[0]


def render_raw_data_summary(raw_events: list[dict]) -> str:
    """Short, deliberately cautious summary of events from always-included
    log sets (Raw Log / Unparsed Data). Their content varies per client and
    isn't parsed by Rapid7, so values are pulled from free text and outliers
    are expected -- hence counts and top values only, no conclusions."""
    if not raw_events:
        return ""
    from collections import Counter
    by_log: Counter = Counter(ev.get("_log_name", "unknown") for ev in raw_events)
    ips: Counter = Counter(); emails: Counter = Counter(); hosts: Counter = Counter()
    times = sorted(t for t in (event_ts(ev) for ev in raw_events) if t)
    for ev in raw_events:
        ids = extract_identifiers(ev)
        ips.update(ids["ips"]); hosts.update(ids["hostnames"])
        emails.update(ids["emails"] | ids["emails_mentioned"])

    def top(counter: Counter) -> str:
        return ", ".join(f"{v} ({c})" for v, c in counter.most_common(5))

    span = (f" between {html.escape(times[0])} and {html.escape(times[-1])}" if len(times) > 1
            else (f" at {html.escape(times[0])}" if times else ""))
    lines = [f"{len(raw_events)} event(s){span} from {html.escape(', '.join(f'{n} ({c})' for n, c in by_log.most_common()))}."]
    if ips:
        lines.append(f"Most frequent IPs: {html.escape(top(ips))}.")
    if emails:
        lines.append(f"Most frequent email addresses: {html.escape(top(emails))}.")
    if hosts:
        lines.append(f"Most frequent hosts: {html.escape(top(hosts))}.")
    return (
        "<p><strong>Raw / unparsed data (lower reliability):</strong> " + " ".join(lines)
        + " These logs aren't parsed by Rapid7, so values come from free text and outliers are likely -- "
        "verify anything important in the Chronological Timeline.</p>"
    )


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _auth_actor_line(actor_label: str, records: list[dict], include_span: bool = True) -> str:
    """One account's sign-ins as a sentence fragment: count, failures,
    source IPs, source hosts, destinations, and (optionally) time span."""
    ips = sorted({a["src_ip"] for a in records if a["src_ip"]})
    hosts = sorted({a["src_host"] for a in records if a["src_host"]})
    dests = sorted({a["dest_asset"] for a in records if a["dest_asset"]})
    failures = sum(1 for a in records if a["result"].upper() != "SUCCESS")
    times = sorted(a["ts"] for a in records if a["ts"])
    parts = [f"{html.escape(actor_label)} authenticated {len(records)} time(s)"]
    if include_span and times:
        parts.append(f"at {html.escape(times[0])}" if times[0] == times[-1]
                     else f"between {html.escape(times[0])} and {html.escape(times[-1])}")
    text = " ".join(parts)
    if failures:
        text += f", including {failures} failed attempt(s)"
    froms = []
    if ips:
        froms.append(f"IP {html.escape(_join_examples(ips))}")
    if hosts:
        froms.append(f"host {html.escape(_join_examples(hosts))}")
    if froms:
        text += ", from " + " and ".join(froms)
    if dests:
        text += f", to {html.escape(_join_examples(dests))}"
    return text


def _join_examples(values: list[str], limit: int = 5) -> str:
    shown = values[:limit]
    more = f" (+{len(values) - limit} more)" if len(values) > limit else ""
    return ", ".join(shown) + more


def _format_location_key(key: tuple, location_regions: dict[tuple, str] | None = None) -> str:
    city, country = key
    label = ", ".join(p for p in [city if city != "?" else "", country if country != "?" else ""] if p)
    region = (location_regions or {}).get(key)
    return f"{label} (region {region})" if region else label


def render_behavioral_narrative(summary: dict, total_events: int) -> tuple[str, str]:
    """Turn the computed behavioral summary into (narrative_html, deviations_html).

    Every sentence is built from counts/values actually present in the data --
    nothing here is inferred beyond what the events themselves show. Deviation
    call-outs are phrased as observations worth reviewing, not conclusions.
    """
    paragraphs: list[str] = []

    # --- Authentication behavior ---
    # One line per account. A free-text search also matches events where a
    # *different* account acted on the searched one (e.g. a directory-sync
    # service account), and lumping them together reads as if the searched
    # user did all of it.
    auth = summary["auth_records"]
    if auth:
        by_actor: dict[str, list[dict]] = {}
        for a in auth:
            by_actor.setdefault(a["actor"] or "unknown", []).append(a)
        if len(by_actor) == 1:
            (actor, records), = by_actor.items()
            label = actor if actor != "unknown" else "The searched entity"
            paragraphs.append(f"<p><strong>Authentication:</strong> {_auth_actor_line(label, records)}.</p>")
        else:
            items = "\n".join(
                f"<li>{_auth_actor_line(actor if actor != 'unknown' else '(account not recorded)', records)}.</li>"
                for actor, records in sorted(by_actor.items(), key=lambda kv: -len(kv[1]))
            )
            paragraphs.append(
                f"<p><strong>Authentication:</strong> {len(auth)} sign-in event(s) across "
                f"{len(by_actor)} account(s):</p><ul>{items}</ul>"
            )

    # --- Explicit-credential logons (Windows 4648) ---
    explicit = summary.get("explicit_cred_records", [])
    if explicit:
        from collections import Counter
        actors = Counter(r["actor"] for r in explicit)
        procs = Counter(r["process"].rsplit("\\", 1)[-1] for r in explicit if r["process"])
        pairs = Counter(f"{r['source_asset']} -> {r['dest_asset']}" if r["source_asset"] != r["dest_asset"]
                        else f"on {r['source_asset']}"
                        for r in explicit if r["source_asset"] or r["dest_asset"])
        paragraphs.append(
            f"<p><strong>Explicit-credential logons (Windows 4648):</strong> {len(explicit)} event(s) by "
            f"{html.escape(', '.join(f'{a} ({n})' for a, n in actors.most_common(5)))}"
            + (f", via {html.escape(', '.join(f'{p} ({n})' for p, n in procs.most_common(5)))}" if procs else "")
            + (f", {html.escape(', '.join(f'{p} ({n})' for p, n in pairs.most_common(5)))}" if pairs else "")
            + ".</p>"
        )

    # --- Sign-in locations (geolocated authentication events only) ---
    location_counts = summary["location_counts"]
    if location_counts:
        location_regions = summary["location_regions"]
        top_locations = ", ".join(
            f"{_format_location_key(key, location_regions)} ({count})" for key, count in location_counts.most_common(8)
        )
        paragraphs.append(
            f"<p><strong>Sign-in locations:</strong> Geolocated authentication activity originated from "
            f"{len(location_counts)} distinct location(s): {html.escape(top_locations)}.</p>"
        )

    # --- Email / Office 365 behavior ---
    mail_actions = summary["mail_action_counts"]
    if mail_actions:
        total_mail = sum(mail_actions.values())
        top_actions = ", ".join(f"{count} {action}" for action, count in mail_actions.most_common(5))
        paragraphs.append(
            f"<p><strong>Email / Office 365 activity:</strong> {total_mail} mail operation(s) were observed, "
            f"including {html.escape(top_actions)}.</p>"
        )

    # --- File / SharePoint behavior ---
    file_actions = summary["file_actions"]
    if file_actions:
        total_file = sum(file_actions.values())
        top_file = ", ".join(f"{count} {action}" for action, count in file_actions.most_common(5))
        paragraphs.append(
            f"<p><strong>File / SharePoint activity:</strong> {total_file} operation(s) were observed, "
            f"including {html.escape(top_file)}.</p>"
        )

    # --- DNS behavior ---
    dns_q = summary["dns_queries"]
    if dns_q:
        total_dns = sum(dns_q.values())
        top_domains = ", ".join(f"{d} ({c})" for d, c in dns_q.most_common(5))
        paragraphs.append(
            f"<p><strong>DNS activity:</strong> {total_dns} quer{'y' if total_dns == 1 else 'ies'} observed, "
            f"most frequently for {html.escape(top_domains)}.</p>"
        )

    # --- Web proxy behavior ---
    proxy = summary["proxy_hosts"]
    if proxy:
        total_proxy = sum(proxy.values())
        top_hosts = ", ".join(f"{h} ({c})" for h, c in proxy.most_common(5))
        paragraphs.append(
            f"<p><strong>Web / proxy activity:</strong> {total_proxy} request(s) observed, "
            f"most frequently to {html.escape(top_hosts)}.</p>"
        )

    # Always say what was left out, so a large log source the summary
    # doesn't understand (e.g. endpoint process events) can't silently
    # disappear from the narrative.
    other_count = summary["category_counts"].get("other", 0)
    if other_count:
        by_source = summary["uncategorized_by_source"].most_common()
        source_list = ", ".join(f"{name} ({count})" for name, count in by_source[:6])
        if len(by_source) > 6:
            source_list += f", +{len(by_source) - 6} more"
        lead = "Also" if paragraphs else "In total,"
        paragraphs.append(
            f"<p><strong>Not summarized:</strong> {lead} {other_count} matching event(s) are not covered above "
            f"because they don't match a log type this summary understands: {html.escape(source_list)}. "
            f"See the Chronological Timeline below.</p>"
        )

    narrative_html = "\n".join(paragraphs) if paragraphs else "<p class='none'>No categorizable activity to summarize.</p>"

    # --- Deviation / notable-pattern checks ---
    deviations: list[str] = []

    for actor, ips in summary["actor_to_ips"].items():
        if len(ips) > 1:
            deviations.append(
                f"<strong>{html.escape(actor)}</strong> authenticated from {len(ips)} distinct IP addresses "
                f"in this window: {html.escape(_join_examples(sorted(ips)))}. Worth confirming this matches "
                f"expected remote-access patterns (VPN pool, multiple offices/devices) for this account."
            )

    # Flag only when sign-ins span more than one state/region or country.
    # City-level geolocation for the same connection routinely flips between
    # neighboring towns, so "two cities" alone is mostly noise. (Rapid7's
    # geoip fields don't include coordinates, so distance can't be measured.)
    for actor, regions in summary["actor_to_regions"].items():
        if len(regions) > 1:
            labels = _join_examples(sorted(
                ", ".join(p for p in [r if r != "?" else "", c if c != "?" else ""] if p) or "unknown"
                for r, c in regions
            ))
            deviations.append(
                f"<strong>{html.escape(actor)}</strong> signed in from {len(regions)} different states/regions "
                f"or countries in this window: {html.escape(labels)}. Worth confirming this matches expected "
                f"travel or remote-access patterns for this account -- sign-ins from distant locations close "
                f"together in time can indicate credential sharing or compromise."
            )

    if summary["mail_deleted_security_subjects"]:
        subs = summary["mail_deleted_security_subjects"]
        deviations.append(
            f"{len(subs)} deleted email(s) referenced security/password/MFA-related subjects, e.g.: "
            f"{html.escape(_join_examples(subs, limit=5))}. Deletion of security-notification emails is a "
            f"pattern sometimes seen in account-takeover attempts to delay detection -- on its own this is "
            f"not confirmation of malicious activity."
        )

    hour_buckets = summary["hour_buckets"]
    if hour_buckets and total_events >= 20:
        peak_hour, peak_count = hour_buckets.most_common(1)[0]
        share = peak_count / total_events
        if share >= 0.4:
            deviations.append(
                f"Activity was concentrated: {peak_count} of {total_events} events ({share:.0%}) occurred "
                f"within the single hour beginning {html.escape(peak_hour)}:00 UTC."
            )

    # Explicit credentials used *from* one machine *to* another is how
    # lateral movement often looks; same-machine 4648s are mostly routine
    # Windows services.
    remote = [r for r in summary.get("explicit_cred_records", [])
              if r["source_asset"] and r["dest_asset"] and r["source_asset"].lower() != r["dest_asset"].lower()]
    if remote:
        pairs = sorted({f"{r['actor']}: {r['source_asset']} -> {r['dest_asset']}" for r in remote})
        deviations.append(
            f"{len(remote)} explicit-credential logon(s) (Windows 4648) went from one machine to another: "
            f"{html.escape(_join_examples(pairs))}. Worth confirming these are expected admin activity -- "
            f"explicit credentials used toward a different host can indicate lateral movement."
        )

    for actor, assets in summary["actor_to_dest_assets"].items():
        if len(assets) > 2:
            deviations.append(
                f"<strong>{html.escape(actor)}</strong> authenticated to {len(assets)} distinct destination "
                f"assets in this window: {html.escape(_join_examples(sorted(assets)))}."
            )

    if deviations:
        deviations_html = (
            "<div class='warn-box'><ul class='deviation-list'>"
            + "\n".join(f"<li>{d}</li>" for d in deviations)
            + "</ul></div>"
        )
    else:
        deviations_html = (
            "<p class='none'>No notable deviations flagged by this heuristic pass. This does not rule out "
            "more subtle issues -- apply analyst judgment.</p>"
        )

    return narrative_html, deviations_html


def group_events_by_day(events: list[dict]) -> list[tuple[str, list[dict]]]:
    """Group already-sorted events into (day, events) pairs, preserving order."""
    groups: dict[str, list[dict]] = {}
    for ev in events:
        ts = event_ts(ev)
        day = ts[:10] if ts else "(no timestamp)"
        groups.setdefault(day, []).append(ev)
    return list(groups.items())


def _day_label(day: str) -> str:
    try:
        d = datetime.strptime(day, "%Y-%m-%d")
        return d.strftime("%A, %B %d, %Y")
    except ValueError:
        return day


def _human_dt(dt: datetime) -> str:
    """Human-readable UTC timestamp, e.g. 'August 12, 2026, 6:05 PM UTC'."""
    return f"{dt.strftime('%B %d, %Y, %I:%M %p').replace(' 0', ' ')} UTC"




def build_report_html(
    client_info: dict,
    entity: str,
    entity_type: str,
    start: datetime,
    end: datetime,
    window_label: str,
    events: list[dict],
    analyst_notes: str = "",
    search_info: dict | None = None,
    back_url: str | None = "/",
) -> str:
    """back_url: target of the report's "Back to Search" button (the IR
    Agent web UI). None hides it - AlertForge opens reports as local files,
    where there's no search page to go back to."""
    generated_at = datetime.now(timezone.utc)

    sources: dict[str, int] = {}
    for ev in events:
        sources[ev["_log_name"]] = sources.get(ev["_log_name"], 0) + 1
    sources_rows = "\n".join(
        f"<tr><td>{html.escape(name)}</td><td>{count}</td></tr>"
        for name, count in sorted(sources.items(), key=lambda x: -x[1])
    )
    source_filter_html = "\n".join(
        f"<label><input type='checkbox' class='source-checkbox' value=\"{html.escape(name)}\" checked> "
        f"{html.escape(name)} <span class='src-count'>({count})</span></label>"
        for name, count in sorted(sources.items(), key=lambda x: -x[1])
    )

    correlation = build_correlation_summary(events)
    n_emails_mentioned = len(correlation["emails_mentioned"])
    n_emails, n_ips, n_hosts, n_users = (
        len(correlation["emails"]),
        len(correlation["ips"]),
        len(correlation["hostnames"]),
        len(correlation["users"]),
    )

    def plural(n: int, word: str) -> str:
        if n == 1:
            return f"{n} {word}"
        return f"{n} {word}es" if word.endswith("s") else f"{n} {word}s"

    exec_summary_text = (
        f"Between {_human_dt(start)} and {_human_dt(end)}, "
        f"activity matching <strong>{html.escape(entity)}</strong> was observed across "
        f"{plural(len(sources), 'log source')}, totaling {plural(len(events), 'event')}. "
        f"The matching events involve {plural(n_emails, 'email account')}, "
        f"{plural(n_users, 'user/account name')}, {plural(n_ips, 'IP address')}, "
        f"and {plural(n_hosts, 'hostname/asset')}."
        + (f" Another {plural(n_emails_mentioned, 'email address')} appear only inside the log text "
           f"(for example, message recipients) and are listed separately."
           if n_emails_mentioned else "")
        if events
        else (
            f"No activity matching <strong>{html.escape(entity)}</strong> was found between "
            f"{_human_dt(start)} and {_human_dt(end)} "
            + ("in the log sets searched for this category. Log sets outside the category "
               "(listed at the top) were not searched."
               if search_info and search_info.get("logsets_skipped")
               else "across the log sources this key can see.")
        )
    )

    # Raw Log / Unparsed Data events get their own cautious summary instead
    # of feeding the main narrative and pattern checks.
    try:
        _cat_config = load_categories()
    except (OSError, ValueError):
        _cat_config = {"always_include": [], "categories": {}}
    raw_events = [ev for ev in events if is_always_included(event_logset(ev), _cat_config)]
    parsed_events = [ev for ev in events if not is_always_included(event_logset(ev), _cat_config)]
    behavioral_summary = build_behavioral_summary(parsed_events)
    behavior_narrative_html, deviations_html = render_behavioral_narrative(behavioral_summary, len(parsed_events))
    behavior_narrative_html += render_raw_data_summary(raw_events)

    search_scope_html = ""
    if search_info and search_info.get("category_labels"):
        searched = search_info.get("logsets_searched", {})
        skipped = search_info.get("logsets_skipped", {})
        always = search_info.get("always_include", [])
        def _ls(d: dict) -> str:
            return ", ".join(f"{n} ({c})" for n, c in sorted(d.items())) or "none"
        search_scope_html = (
            f'<div class="meta-line">Category: {html.escape(", ".join(search_info["category_labels"]))}'
            + (f" (+ {html.escape(', '.join(always))})" if always and search_info.get("categories") != [ALL_CATEGORY] else "")
            + f' &nbsp;|&nbsp; Log sets searched: {html.escape(_ls(searched))}</div>'
            + (f'<div class="meta-line">Not searched (outside this category): {html.escape(_ls(skipped))}</div>'
               if skipped else "")
        )
    n_locations = len(behavioral_summary["location_counts"])

    # Per-IP location lookup for the IP Addresses entity table -- keyed off
    # whichever source-IP field the event actually used (geoip only exists
    # alongside a source_ip/source_asset_address value, never in isolation).
    ip_locations: dict[str, str] = {}
    for ev in events:
        parsed = _parse_event_message(ev)
        loc = extract_location(parsed) if parsed else None
        if not loc:
            continue
        src_ip = parsed.get("source_ip") or parsed.get("source_asset_address") or parsed.get("client_ip") or ""
        if src_ip and src_ip not in ip_locations:
            ip_locations[src_ip] = _location_label(loc)

    def entity_table_header(with_location: bool) -> str:
        header = (
            "<tr><th data-sort='text'>Value</th><th data-sort='num'>Event Count</th><th data-sort='num'># Log Sources</th>"
            "<th data-sort='text'>First Seen (UTC)</th><th data-sort='text'>Last Seen (UTC)</th><th>Log Sources</th>"
        )
        if with_location:
            header += "<th data-sort='text'>Location</th>"
        return header + "</tr>"

    def entity_section(anchor: str, title: str, bucket: dict, location_map: dict[str, str] | None = None) -> str:
        if not bucket:
            return f"<h3 id=\"ent-{anchor}\">{html.escape(title)} (0)</h3><p class='none'>None observed.</p>"
        return f"""
        <h3 id="ent-{anchor}">{html.escape(title)} ({len(bucket)})</h3>
        <div class="table-wrap">
          <table class="entities sortable" id="tbl-{anchor}">
            <thead>{entity_table_header(location_map is not None)}</thead>
            <tbody>{entity_table_rows_html(bucket, location_map)}</tbody>
          </table>
        </div>"""

    affected_entities_html = (
        entity_section("emails", "Email Accounts", correlation["emails"])
        + entity_section("users", "User / Account Names", correlation["users"])
        + entity_section("ips", "IP Addresses", correlation["ips"], location_map=ip_locations)
        + entity_section("hosts", "Hostnames / Assets", correlation["hostnames"])
        + (f"<details><summary><strong>Other Email Addresses Mentioned in Log Text ({n_emails_mentioned})</strong>"
           f" -- addresses that appear inside events (e.g. message recipients) but not as the account "
           f"performing the activity</summary>"
           + entity_section("emails-mentioned", "Other Email Addresses Mentioned", correlation["emails_mentioned"])
           + "</details>"
           if n_emails_mentioned else "")
        if events
        else ""
    )

    day_groups = group_events_by_day(events)
    timeline_html_parts = []
    for i, (day, day_events) in enumerate(day_groups):
        is_last = i == len(day_groups) - 1  # most recent day, since events are chronological ascending
        rows = "\n".join(
            f"<tr data-source=\"{html.escape(ev['_log_name'])}\">"
            f"<td class='ts'>{html.escape(event_ts(ev) or '(no timestamp)')}</td>"
            f"<td class='src'>{html.escape(ev['_log_name'])}</td>"
            f"<td class='msg'>{html.escape(humanize_event(ev))}</td></tr>"
            for ev in day_events
        )
        timeline_html_parts.append(f"""
        <details class="day-group" {"open" if is_last else ""}>
          <summary><span class="day-date">{html.escape(_day_label(day))}</span><span class="day-badge">{len(day_events)} events</span></summary>
          <div class="table-wrap">
            <table class="timeline">
              <thead><tr><th>Timestamp (UTC)</th><th>Log Source</th><th>Event</th></tr></thead>
              <tbody>{rows}</tbody>
            </table>
          </div>
        </details>""")
    timeline_html = "\n".join(timeline_html_parts)

    raw_html_parts = []
    raw_budget = RAW_EVENT_LIMIT
    for day, day_events in day_groups:
        if raw_budget <= 0:
            break
        day_events = day_events[:raw_budget]
        raw_budget -= len(day_events)
        raw_rows = "\n".join(
            f"<tr data-source=\"{html.escape(ev['_log_name'])}\">"
            f"<td class='ts'>{html.escape(event_ts(ev) or '(no timestamp)')}</td>"
            f"<td class='src'>{html.escape(ev['_log_name'])}</td>"
            f"<td class='raw'>{html.escape(json.dumps(ev, default=str, separators=(',', ':')))}</td></tr>"
            for ev in day_events
        )
        raw_html_parts.append(f"""
        <details class="raw-day-group">
          <summary><span class="day-date">{html.escape(_day_label(day))}</span><span class="day-badge">{len(day_events)} events</span></summary>
          <div class="table-wrap">
            <table class="timeline">
              <thead><tr><th>Timestamp (UTC)</th><th>Log Source</th><th>Raw JSON</th></tr></thead>
              <tbody>{raw_rows}</tbody>
            </table>
          </div>
        </details>""")
    raw_log_html = "\n".join(raw_html_parts)

    stat_cards = f"""
      <a class="stat-card" href="#timeline"><div class="stat-value">{len(events)}</div><div class="stat-label">Total Events</div></a>
      <a class="stat-card" href="#sources"><div class="stat-value">{len(sources)}</div><div class="stat-label">Log Sources</div></a>
      <a class="stat-card" href="#ent-emails"><div class="stat-value">{n_emails}</div><div class="stat-label">Email Accounts</div></a>
      <a class="stat-card" href="#ent-ips"><div class="stat-value">{n_ips}</div><div class="stat-label">IP Addresses</div></a>
      <a class="stat-card" href="#ent-hosts"><div class="stat-value">{n_hosts}</div><div class="stat-label">Hostnames / Assets</div></a>
      <a class="stat-card" href="#timeline"><div class="stat-value">{len(day_groups)}</div><div class="stat-label">Days With Activity</div></a>
      <a class="stat-card" href="#summary"><div class="stat-value">{n_locations}</div><div class="stat-label">Locations Seen</div></a>
    """

    # Entities associated with the searched account (its public sign-in IPs,
    # senders of mail blocked for it, file hashes) - see
    # client_report.collect_associated for what's excluded and why. Not
    # labelled as indicators of compromise: appearing here doesn't mean
    # an address or sender was used by an attacker.
    from .client_report import collect_associated, associated_tables_html
    associated_html = associated_tables_html(collect_associated(events, entity, search_info), table_class="entities")

    notes_section = ""
    if analyst_notes.strip():
        notes_html = html.escape(analyst_notes).replace("\n", "<br>")
        notes_section = f"""
  <details class="report-section" id="notes" open>
    <summary><h2>Analyst Notes</h2></summary>
    <div class="section-body">
      <div class="notes-block">{notes_html}</div>
    </div>
  </details>"""

    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>InsightIDR Correlation Report - {html.escape(client_info['name'])} - {html.escape(entity)}</title>
<script>
(function() {{
  try {{
    var t = localStorage.getItem('r7-theme');
    if (t === 'dark' || t === 'light') document.documentElement.setAttribute('data-theme', t);
  }} catch (e) {{}}
}})();
</script>
<style>
  :root {{
    /* Neutral palette (company-agnostic) */
    --head-bg: #334155; --head-bg-2: #475569;
    --accent: #2563eb; --accent-light: #e0e9fb; --bg: #f6f7fb; --card-bg: #fff;
    --border: #e3e5ec; --text: #1a1a2e; --text-muted: #6b7280; --mono: Consolas, 'SFMono-Regular', monospace;
    --table-head-bg: #fafafd; --quicknav-bg: rgba(246,247,251,0.92); --ts-color: #333; --raw-color: #444;
    --src-color: #555; --none-color: #999; --input-border: #ccc;
    --info-bg: #eef2f7; --info-border: #cbd5e1; --info-text: #1e293b;
    --warn-bg: #fef3c7; --warn-border: #f59e0b; --warn-text: #78350f;
  }}
  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme="light"]) {{
      --accent: #60a5fa; --accent-light: #1e2a3d; --bg: #14151f; --card-bg: #1c1e2b;
      --border: #333650; --text: #e5e7eb; --text-muted: #9ca3af;
      --table-head-bg: #23253a; --quicknav-bg: rgba(20,21,31,0.92); --ts-color: #cbd0dc; --raw-color: #b8bdc9;
      --src-color: #a9aebb; --none-color: #7d8291; --input-border: #3a3d55;
      --info-bg: #23324a; --info-border: #35507a; --info-text: #cfe0f5;
      --warn-bg: #3a2c1c; --warn-border: #7a5323; --warn-text: #f0c48a;
    }}
  }}
  :root[data-theme="dark"] {{
    --accent: #60a5fa; --accent-light: #1e2a3d; --bg: #14151f; --card-bg: #1c1e2b;
    --border: #333650; --text: #e5e7eb; --text-muted: #9ca3af;
    --table-head-bg: #23253a; --quicknav-bg: rgba(20,21,31,0.92); --ts-color: #cbd0dc; --raw-color: #b8bdc9;
    --src-color: #a9aebb; --none-color: #7d8291; --input-border: #3a3d55;
    --info-bg: #23324a; --info-border: #35507a; --info-text: #cfe0f5;
    --warn-bg: #3a2c1c; --warn-border: #7a5323; --warn-text: #f0c48a;
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, 'Segoe UI', Arial, sans-serif; margin: 0; color: var(--text); background: var(--bg); }}
  .wrap {{ max-width: 1080px; margin: 0 auto; padding: 2rem 1.5rem 4rem; }}
  header.report-header {{ background: linear-gradient(135deg, var(--head-bg), var(--head-bg-2)); color: #fff; padding: 2rem 1.75rem; border-radius: 12px; margin-bottom: 1.5rem; border-bottom: 4px solid var(--accent); }}
  header.report-header h1 {{ margin: 0 0 0.25rem; font-size: 1.5rem; }}
  header.report-header .subtitle {{ opacity: 0.9; font-size: 1rem; }}
  header.report-header .meta-line {{ opacity: 0.85; font-size: 0.8rem; margin-top: 0.75rem; }}
  nav.quicknav {{ position: sticky; top: 0; z-index: 10; background: var(--quicknav-bg); backdrop-filter: blur(6px); padding: 0.6rem 0; margin-bottom: 1rem; display: flex; gap: 1.25rem; font-size: 0.85rem; border-bottom: 1px solid var(--border); }}
  nav.quicknav a {{ color: var(--accent); text-decoration: none; font-weight: 600; }}
  nav.quicknav a:hover {{ text-decoration: underline; }}
  .stat-row {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 0.75rem; margin-bottom: 1.5rem; }}
  .stat-card {{ display: block; background: var(--card-bg); border: 1px solid var(--border); border-radius: 10px; padding: 0.9rem 1rem; text-align: center; text-decoration: none; color: inherit; cursor: pointer; transition: transform 0.12s ease, box-shadow 0.12s ease, border-color 0.12s ease; }}
  .stat-card:hover {{ border-color: var(--accent); box-shadow: 0 3px 10px rgba(232,121,47,0.2); transform: translateY(-2px); }}
  .stat-value {{ font-size: 1.5rem; font-weight: 700; color: var(--accent); }}
  .stat-label {{ font-size: 0.75rem; color: var(--text-muted); margin-top: 0.15rem; }}
  details.report-section {{ background: var(--card-bg); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; margin-bottom: 1.25rem; counter-increment: section-counter; }}
  .wrap {{ counter-reset: section-counter; }}
  details.report-section > summary {{
    font-size: 1rem; margin: 0; padding: 0.8rem 1.5rem; background: linear-gradient(90deg, var(--head-bg), var(--head-bg-2)); color: #fff;
    cursor: pointer; list-style: none; display: flex; align-items: center; gap: 0.6rem;
  }}
  details.report-section > summary::-webkit-details-marker {{ display: none; }}
  details.report-section > summary::before {{ content: "\\25B8"; display: inline-block; transition: transform 0.15s; opacity: 0.7; font-size: 0.8rem; }}
  details.report-section[open] > summary::before {{ transform: rotate(90deg); }}
  details.report-section > summary h2 {{ font-size: 1rem; margin: 0; color: inherit; display: inline; }}
  details.report-section > summary h2::before {{ content: counter(section-counter) "  "; font-weight: 800; color: var(--accent); opacity: 1; }}
  .section-body {{ padding: 1rem 1.5rem 1.25rem; }}
  h3 {{ font-size: 0.9rem; margin: 1.1rem 0 0.4rem; color: var(--head-bg); border-bottom: 2px solid var(--accent); padding-bottom: 0.2rem; display: inline-block; }}
  h3:first-child {{ margin-top: 0; }}
  .behavior-narrative p {{ margin: 0 0 0.7rem; line-height: 1.6; }}
  .warn-box {{ background: var(--warn-bg); border: 1px solid var(--warn-border); color: var(--warn-text); border-radius: 8px; padding: 1rem 1.25rem; margin-top: 0.3rem; }}
  ul.deviation-list {{ margin: 0; padding-left: 1.3rem; }}
  ul.deviation-list li {{ margin-bottom: 0.6rem; line-height: 1.55; }}
  .section-controls {{ display: flex; gap: 0.6rem; margin-bottom: 1rem; }}
  .section-controls button {{
    background: var(--card-bg); border: 1px solid var(--border); border-radius: 6px; padding: 0.5rem 0.9rem; font-size: 0.8rem; font-weight: 600; cursor: pointer; color: var(--text);
  }}
  .section-controls button:hover {{ background: var(--accent-light); border-color: var(--accent); }}
  .header-actions {{ display: flex; flex-wrap: wrap; gap: 0.75rem; }}
  .print-btn {{
    display: inline-flex; align-items: center; gap: 0.4rem; background: #fff; color: var(--accent); border: 1px solid rgba(255,255,255,0.6);
    padding: 0.5rem 1rem; border-radius: 6px; font-size: 0.85rem; font-weight: 600; cursor: pointer; margin-top: 1rem; text-decoration: none;
  }}
  .print-btn:hover {{ background: var(--accent-light); }}
  .source-filter {{ display: flex; flex-wrap: wrap; gap: 0.5rem 1rem; background: var(--table-head-bg); border: 1px solid var(--border); border-radius: 6px; padding: 0.6rem 0.9rem; margin-top: 0.5rem; max-height: 140px; overflow-y: auto; font-size: 0.8rem; }}
  .source-filter label {{ display: flex; align-items: center; gap: 0.35rem; white-space: nowrap; }}
  .src-count {{ color: var(--text-muted); }}
  .filter-actions {{ display: flex; gap: 0.5rem; margin-top: 0.5rem; }}
  .filter-actions button {{ background: var(--card-bg); border: 1px solid var(--border); border-radius: 6px; padding: 0.3rem 0.7rem; font-size: 0.75rem; cursor: pointer; color: var(--text); }}
  ul.ioc-list {{ margin: 0.3rem 0 0.8rem; padding-left: 1.3rem; font-family: var(--mono); font-size: 0.82rem; }}
  ul.ioc-list li {{ margin-bottom: 0.2rem; }}
  .notes-block {{
    white-space: pre-wrap; line-height: 1.6; font-size: 0.95rem; padding: 1rem 1.25rem;
    background: var(--info-bg); border: 1px solid var(--info-border); color: var(--info-text); border-radius: 8px;
  }}
  @media print {{
    /* Printed/PDF output is always the light theme, regardless of on-screen dark mode. */
    :root {{
      --head-bg: #334155 !important; --head-bg-2: #475569 !important;
      --accent: #2563eb !important; --accent-light: #e0e9fb !important; --bg: #fff !important; --card-bg: #fff !important;
      --border: #e3e5ec !important; --text: #1a1a2e !important; --text-muted: #6b7280 !important;
      --table-head-bg: #fafafd !important; --quicknav-bg: rgba(246,247,251,0.92) !important; --ts-color: #333 !important;
      --raw-color: #444 !important; --src-color: #555 !important; --none-color: #999 !important; --input-border: #ccc !important;
      --info-bg: #eef2f7 !important; --info-border: #cbd5e1 !important; --info-text: #1e293b !important;
      --warn-bg: #fef3c7 !important; --warn-border: #f59e0b !important; --warn-text: #78350f !important;
    }}
    body {{ background: #fff; }}
    .wrap {{ max-width: 100%; padding: 0; }}
    nav.quicknav, .print-btn, .timeline-controls, .filter-actions, table.entities th {{ }}
    .print-hide, nav.quicknav, .timeline-controls {{ display: none !important; }}
    header.report-header {{ background: linear-gradient(135deg, #334155, #475569) !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; border-radius: 0; }}
    details.report-section > summary {{ background: linear-gradient(90deg, #334155, #475569) !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    table.sources th, table.timeline th, table.entities th {{ background: #334155 !important; color: #fff !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    details.report-section {{ break-inside: avoid-page; border: 1px solid #ccc; }}
    details.day-group {{ break-inside: avoid-page; }}
    .section-controls {{ display: none !important; }}
    #rawlog {{ display: none !important; }}
    .stat-row {{ break-inside: avoid-page; }}
    table {{ font-size: 0.72rem; }}
    a {{ color: inherit; text-decoration: none; }}
    /* Repeating per-page header/footer
       (supported in current Chromium print/PDF; degrades harmlessly elsewhere). */
    @page {{
      margin: 2.4cm 1.5cm 2cm;
      @top-center {{
        content: "Rapid7 InsightIDR Correlation Report";
        font-family: Arial, sans-serif; font-size: 9pt; font-weight: 700; color: #334155;
      }}
      @bottom-center {{
        content: "Confidential  |  Page " counter(page) " of " counter(pages);
        font-family: Arial, sans-serif; font-size: 8pt; color: #6b7280;
      }}
    }}
  }}
  table.meta {{ border-collapse: collapse; }}
  table.meta td {{ padding: 0.2rem 0.75rem 0.2rem 0; vertical-align: top; font-size: 0.85rem; }}
  table.meta td:first-child {{ font-weight: 600; color: var(--text-muted); white-space: nowrap; }}
  .exec-summary {{ background: var(--info-bg); border: 1px solid var(--info-border); color: var(--info-text); border-radius: 8px; padding: 1rem 1.25rem; font-size: 0.98rem; line-height: 1.55; }}
  .table-wrap {{ overflow-x: auto; }}
  table.sources, table.timeline, table.entities {{ border-collapse: collapse; width: 100%; margin-top: 0.5rem; font-size: 0.82rem; }}
  table.sources td, table.sources th, table.timeline td, table.timeline th, table.entities td, table.entities th {{
    border: 1px solid var(--border); padding: 0.4rem 0.6rem; text-align: left; vertical-align: top;
  }}
  table.sources th, table.timeline th, table.entities th {{ background: var(--head-bg); font-weight: 600; position: sticky; top: 0; color: #fff; }}
  table.entities th.sorted-asc::after {{ content: " \\25B2"; font-size: 0.65rem; }}
  table.entities th.sorted-desc::after {{ content: " \\25BC"; font-size: 0.65rem; }}
  table.entities th {{ cursor: pointer; user-select: none; }}
  td.ts {{ white-space: nowrap; font-family: var(--mono); color: var(--ts-color); font-size: 0.78rem; }}
  td.src {{ white-space: nowrap; color: var(--src-color); }}
  td.msg {{ font-family: var(--mono); font-size: 0.78rem; word-break: break-word; }}
  td.src-list {{ color: var(--text-muted); font-size: 0.72rem; }}
  .none {{ color: var(--none-color); font-style: italic; font-size: 0.85rem; }}
  .small {{ color: var(--text-muted); font-size: 0.78rem; }}
  .footer {{ margin-top: 1.5rem; padding-top: 0.75rem; border-top: 1px solid var(--border); color: var(--text-muted); font-size: 0.75rem; text-align: center; }}
  .timeline-controls {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.75rem; flex-wrap: wrap; }}
  .timeline-controls input[type=search] {{
    flex: 1; min-width: 220px; padding: 0.5rem 0.75rem; border: 1px solid var(--border); border-radius: 6px; font-size: 0.85rem; background: var(--card-bg); color: var(--text);
  }}
  .timeline-controls button {{
    background: var(--card-bg); border: 1px solid var(--border); border-radius: 6px; padding: 0.5rem 0.9rem; font-size: 0.8rem; cursor: pointer; color: var(--text);
  }}
  .timeline-controls button:hover {{ background: var(--accent-light); border-color: var(--accent); }}
  details.day-group, details.raw-day-group {{ border: 1px solid var(--border); border-radius: 8px; margin-bottom: 0.6rem; overflow: hidden; }}
  details.day-group summary, details.raw-day-group summary {{
    padding: 0.6rem 0.9rem; cursor: pointer; background: var(--table-head-bg); display: flex; align-items: center; gap: 0.75rem; font-size: 0.88rem; list-style: none; color: var(--text);
  }}
  details.day-group summary::-webkit-details-marker, details.raw-day-group summary::-webkit-details-marker {{ display: none; }}
  details.day-group summary::before, details.raw-day-group summary::before {{ content: "\\25B8"; display: inline-block; transition: transform 0.15s; color: var(--text-muted); }}
  details.day-group[open] summary::before, details.raw-day-group[open] summary::before {{ transform: rotate(90deg); }}
  .day-date {{ font-weight: 600; }}
  .day-badge {{ background: var(--accent-light); color: var(--accent); font-size: 0.72rem; font-weight: 600; padding: 0.15rem 0.55rem; border-radius: 999px; }}
  details.day-group .table-wrap, details.raw-day-group .table-wrap {{ padding: 0 0.75rem 0.6rem; }}
  td.raw {{ font-family: var(--mono); font-size: 0.68rem; word-break: break-all; white-space: pre-wrap; color: var(--raw-color); }}
  #rawlog .hint {{ margin: 0 0 0.75rem; }}
  tr.filtered-hide {{ display: none !important; }}
  details.filtered-hide {{ display: none !important; }}
</style>
</head>
<body>
<div class="wrap">
  <header class="report-header">
    <h1>Rapid7 InsightIDR Correlation Report</h1>
    <div class="subtitle">{html.escape(client_info['name'])} &middot; {html.escape(entity)} ({html.escape(entity_type)})</div>
    <div class="meta-line">Window: {html.escape(window_label)} ({_human_dt(start)} to {_human_dt(end)}) &nbsp;|&nbsp; Generated {_human_dt(generated_at)}</div>
    {search_scope_html}
    <div class="header-actions print-hide">
      {f'<a class="print-btn" href="{html.escape(back_url)}">&larr; Back to Search</a>' if back_url else ""}
      <button class="print-btn" onclick="window.print()">Download / Print Report (PDF)</button>
      <button class="print-btn" id="themeToggleBtn" onclick="toggleTheme()">Dark Mode</button>
    </div>
  </header>

  <nav class="quicknav print-hide">
    <a href="#summary">Executive Summary</a>
    {"<a href='#notes'>Analyst Notes</a>" if notes_section else ""}
    <a href="#entities">All Entities Seen</a>
    <a href="#sources">Log Sources</a>
    <a href="#timeline">Timeline</a>
    {"<a href='#rawlog'>Raw Event Log</a>" if events else ""}
    <a href="#associated">Associated Entities</a>
  </nav>

  <div class="stat-row">{stat_cards}</div>

  <div class="section-controls print-hide">
    <button type="button" onclick="expandAllSections()">Expand all sections</button>
    <button type="button" onclick="collapseAllSections()">Collapse all sections</button>
  </div>

  <details class="report-section" id="summary" open>
    <summary><h2>Executive Summary</h2></summary>
    <div class="section-body">
      <div class="exec-summary">{exec_summary_text}</div>
      {f'<div class="behavior-narrative" style="margin-top:1rem;">{behavior_narrative_html}</div>' if behavior_narrative_html else ""}
      {f'<h3>Notable Patterns / Worth Reviewing</h3>{deviations_html}' if events else ""}
    </div>
  </details>
{notes_section}
  <details class="report-section" id="entities" open>
    <summary><h2>All Entities Seen (Correlated Across Log Sources)</h2></summary>
    <div class="section-body">
    {affected_entities_html if affected_entities_html else "<p class='none'>None -- no matching activity in this window.</p>"}
    </div>
  </details>

  <details class="report-section" id="sources" open>
    <summary><h2>Matched Log Sources ({len(sources)})</h2></summary>
    <div class="section-body">
    <div class="table-wrap">
    {"<table class='sources'><thead><tr><th>Log Source</th><th>Event Count</th></tr></thead><tbody>" + sources_rows + "</tbody></table>" if sources else "<p class='none'>None</p>"}
    </div>
    </div>
  </details>

  <details class="report-section" id="timeline" open>
    <summary><h2>Chronological Timeline ({len(events)} events across {len(day_groups)} day{'s' if len(day_groups) != 1 else ''})</h2></summary>
    <div class="section-body">
    {"" if events else "<p class='none'>No matching events found in this window in the log sources searched.</p>"}
    {f'''
    <div class="timeline-controls">
      <input type="search" id="timelineSearch" placeholder="Search timeline (user, IP, subject, action...)" oninput="filterTimeline()">
      <button onclick="expandAllDays()">Expand all</button>
      <button onclick="collapseAllDays()">Collapse all</button>
    </div>
    <div class="print-hide">
      <div class="hint" style="font-size:0.75rem;color:var(--text-muted);margin-top:0.5rem;">Filter by log source:</div>
      <div class="source-filter">{source_filter_html}</div>
      <div class="filter-actions">
        <button type="button" onclick="selectAllSources(true)">Select all</button>
        <button type="button" onclick="selectAllSources(false)">Select none</button>
      </div>
    </div>
    ''' if events else ""}
    {timeline_html}
    </div>
  </details>

  {f'''
  <details class="report-section" id="rawlog">
    <summary><h2>Raw Event Log (Advanced -- {min(len(events), RAW_EVENT_LIMIT)} of {len(events)} events)</h2></summary>
    <div class="section-body">
      <p class="hint" style="font-size:0.8rem;color:var(--text-muted);">Full raw JSON payload per matched event, for deep-dive troubleshooting. Excluded from print/PDF export -- the Chronological Timeline above is the report deliverable.{f" To keep the report a manageable size only the first {RAW_EVENT_LIMIT} events are included here; every event is still listed in the Chronological Timeline, and the rest can be pulled from Rapid7 directly." if len(events) > RAW_EVENT_LIMIT else ""}</p>
      <div class="timeline-controls print-hide">
        <button type="button" onclick="expandAllRawDays()">Expand all</button>
        <button type="button" onclick="collapseAllRawDays()">Collapse all</button>
      </div>
      {raw_log_html}
    </div>
  </details>
  ''' if events else ""}

  <details class="report-section" id="associated" open>
    <summary><h2>Appendix: Associated Entities</h2></summary>
    <div class="section-body">
    {associated_html}
    </div>
  </details>

  <div class="footer">Generated by AlertForge &middot; Rapid7 InsightIDR Correlation Report &middot; {_human_dt(generated_at)}</div>
</div>

<script>
function isDarkActive() {{
  var t = document.documentElement.getAttribute('data-theme');
  return t === 'dark' || (!t && window.matchMedia('(prefers-color-scheme: dark)').matches);
}}
function updateThemeButton() {{
  var btn = document.getElementById('themeToggleBtn');
  if (btn) btn.textContent = isDarkActive() ? 'Light Mode' : 'Dark Mode';
}}
function toggleTheme() {{
  var next = isDarkActive() ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try {{ localStorage.setItem('r7-theme', next); }} catch (e) {{}}
  updateThemeButton();
}}
updateThemeButton();

function getSelectedSources() {{
  var boxes = document.querySelectorAll('.source-checkbox');
  var selected = new Set();
  boxes.forEach(function(b) {{ if (b.checked) selected.add(b.value); }});
  return selected;
}}
function filterTimeline() {{
  var q = document.getElementById('timelineSearch').value.toLowerCase();
  var allBoxes = document.querySelectorAll('.source-checkbox');
  var selectedSources = getSelectedSources();
  var sourceFilterActive = allBoxes.length > 0 && selectedSources.size < allBoxes.length;
  document.querySelectorAll('.day-group').forEach(function(group) {{
    var anyVisible = false;
    group.querySelectorAll('tbody tr').forEach(function(row) {{
      var src = row.getAttribute('data-source');
      var srcMatch = !sourceFilterActive || selectedSources.has(src);
      var textMatch = !q || row.textContent.toLowerCase().indexOf(q) !== -1;
      var match = srcMatch && textMatch;
      row.classList.toggle('filtered-hide', !match);
      if (match) anyVisible = true;
    }});
    group.classList.toggle('filtered-hide', !anyVisible);
    if (q || sourceFilterActive) {{ group.open = anyVisible; }}
  }});
}}
function selectAllSources(state) {{
  document.querySelectorAll('.source-checkbox').forEach(function(b) {{ b.checked = state; }});
  filterTimeline();
}}
document.querySelectorAll('.source-checkbox').forEach(function(b) {{ b.addEventListener('change', filterTimeline); }});

function expandAllDays() {{ document.querySelectorAll('.day-group').forEach(function(d) {{ d.open = true; }}); }}
function collapseAllDays() {{ document.querySelectorAll('.day-group').forEach(function(d) {{ d.open = false; }}); }}

function expandAllRawDays() {{ document.querySelectorAll('.raw-day-group').forEach(function(d) {{ d.open = true; }}); }}
function collapseAllRawDays() {{ document.querySelectorAll('.raw-day-group').forEach(function(d) {{ d.open = false; }}); }}

function expandAllSections() {{ document.querySelectorAll('.report-section').forEach(function(d) {{ d.open = true; }}); }}
function collapseAllSections() {{ document.querySelectorAll('.report-section').forEach(function(d) {{ d.open = false; }}); }}

// Force every section and day group open when printing/saving as PDF so
// collapsed content isn't silently omitted, then restore whatever state
// the user had before printing.
var _preprintOpenState = null;
var _preprintSectionState = null;
window.addEventListener('beforeprint', function() {{
  _preprintOpenState = Array.prototype.map.call(document.querySelectorAll('.day-group'), function(d) {{ return d.open; }});
  document.querySelectorAll('.day-group').forEach(function(d) {{ d.open = true; }});
  _preprintSectionState = Array.prototype.map.call(document.querySelectorAll('.report-section'), function(d) {{ return d.open; }});
  document.querySelectorAll('.report-section').forEach(function(d) {{ d.open = true; }});
}});
window.addEventListener('afterprint', function() {{
  if (_preprintOpenState) {{
    document.querySelectorAll('.day-group').forEach(function(d, i) {{ d.open = _preprintOpenState[i]; }});
    _preprintOpenState = null;
  }}
  if (_preprintSectionState) {{
    document.querySelectorAll('.report-section').forEach(function(d, i) {{ d.open = _preprintSectionState[i]; }});
    _preprintSectionState = null;
  }}
}});

function sortTable(table, colIndex, type) {{
  var tbody = table.querySelector('tbody');
  var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
  var th = table.querySelectorAll('th')[colIndex];
  var asc = !th.classList.contains('sorted-asc');
  table.querySelectorAll('th').forEach(function(h) {{ h.classList.remove('sorted-asc', 'sorted-desc'); }});
  th.classList.add(asc ? 'sorted-asc' : 'sorted-desc');
  rows.sort(function(a, b) {{
    var av = a.children[colIndex].textContent.trim();
    var bv = b.children[colIndex].textContent.trim();
    if (type === 'num') {{
      return asc ? (parseFloat(av) || 0) - (parseFloat(bv) || 0) : (parseFloat(bv) || 0) - (parseFloat(av) || 0);
    }}
    return asc ? av.localeCompare(bv) : bv.localeCompare(av);
  }});
  rows.forEach(function(r) {{ tbody.appendChild(r); }});
}}
document.querySelectorAll('table.sortable').forEach(function(table) {{
  table.querySelectorAll('th[data-sort]').forEach(function(th, idx) {{
    th.addEventListener('click', function() {{
      var headers = Array.prototype.slice.call(table.querySelectorAll('th'));
      var colIndex = headers.indexOf(th);
      sortTable(table, colIndex, th.getAttribute('data-sort'));
    }});
  }});
}});
</script>
</body>
</html>
"""


def save_report(client_info: dict, entity: str, report_html: str) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    safe_client = re.sub(r"[^A-Za-z0-9_-]+", "_", client_info["name"])
    safe_entity = re.sub(r"[^A-Za-z0-9_-]+", "_", entity)
    generated_at = datetime.now(timezone.utc)
    filename = f"{safe_client}_{safe_entity}_{generated_at.strftime('%Y%m%dT%H%M%SZ')}.html"
    out_path = REPORTS_DIR / filename
    out_path.write_text(report_html, encoding="utf-8")
    return out_path
