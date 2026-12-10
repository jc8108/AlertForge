"""Tests for the plugin framework and the built-in IR Agent plugin.

Run:  python test_plugins.py
(No network, no API keys, no windows opened - Rapid7 and the credential
store are faked.)
"""

import json
import os
import shutil
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from alertforge.api import Plugin, EntityType, PluginContext  # noqa: E402
from alertforge.entities import Entity, detect_entity, entity_from_field  # noqa: E402
from alertforge.registry import PluginRegistry  # noqa: E402


def check(name, cond):
    print(f"[{'PASS' if cond else 'FAIL'}] {name}")
    if not cond:
        raise SystemExit(1)


# ---------------- entity detection ----------------
def t(text):
    e = detect_entity(text)
    return (e.type, e.value) if e else None

check("IPv4 detected", t("10.1.2.3") == ("ip", "10.1.2.3"))
check("IPv6 detected", t("fe80::1") == ("ip", "fe80::1"))
check("defanged IP is refanged", t("8.8.8[.]8") == ("ip", "8.8.8.8"))
check("SHA256 detected and lowercased", t("A" * 64) == ("hash", "a" * 64))
check("email detected", t("jdoe@contoso.com")[0] == "email")
check("URL detected", t("https://evil.example/login")[0] == "url")
check("DOMAIN\\user detected as user", t("CORP\\jdoe") == ("user", "CORP\\jdoe"))
check("domain detected", t("evil.example.com") == ("domain", "evil.example.com"))
check("file names are not domains", t("svchost.exe") is None and t("invoice.pdf") is None)
check("machine-looking name -> host", t("ws-0142") == ("host", "ws-0142"))
check("plain word -> user", t("jdoe") == ("user", "jdoe"))
check("sentences are not entities", t("logged in from home") is None)
check("multi-line selections are not entities", t("a\nb") is None)
check("surrounding quotes stripped", t('"10.0.0.1",') == ("ip", "10.0.0.1"))

f = entity_from_field
check("src_ip field -> ip", f("src_ip", "1.2.3.4").type == "ip")
check("user field with @ -> email", f("user", "a@b.com").type == "email")
check("user field -> user", f("user", "jdoe").type == "user")
check("host field -> host", f("host", "WS-01").type == "host")
check("domain field (AD domain) -> plain text, not a DNS domain", f("domain", "CONTOSO").type == "text")
check("process_sha256 field -> hash", f("process_sha256", "b" * 64).type == "hash")
check("blank value -> nothing", f("src_ip", "") is None)
check("free-text field one word -> plain text, no guessed user/host", f("cmdline", "whoami").type == "text")
check("a process name is right-clickable as text", f("process", "svchost.exe").type == "text")
from alertforge.entities import text_entity  # noqa: E402
check("text_entity skips blank, multi-line and very long values",
      text_entity("  ") is None and text_entity("a\nb") is None and text_entity("x" * 1001) is None)
check("free-text field with an IP still works", f("remote_address", "9.9.9.9").type == "ip")
check("an IP field with a port drops the port",
      f("src_ip", "203.0.113.9:51234").value == "203.0.113.9" and f("client_ip", "[2001:db8::1]:443").value == "2001:db8::1")


# ---------------- registry ----------------
class FakeBridge:
    def __init__(self):
        self.settings = {}
        self.secrets = {}
        self.data = tempfile.mkdtemp()

    def get_plugin_setting(self, pid, key, default=None):
        return self.settings.get(pid, {}).get(key, default)

    def set_plugin_setting(self, pid, key, value):
        self.settings.setdefault(pid, {})[key] = value

    def get_secret(self, name):
        return self.secrets.get(name)

    def set_secret(self, name, value):
        if value:
            self.secrets[name] = value
        else:
            self.secrets.pop(name, None)

    def secrets_available(self):
        return True

    def plugin_data_path(self, pid, name):
        os.makedirs(os.path.join(self.data, pid), exist_ok=True)
        return os.path.join(self.data, pid, name)


class Good(Plugin):
    id = "good"
    name = "Good"

    def register(self, ctx):
        ctx.add_tab("Good Tab", lambda parent: None, accepts=[EntityType.IP], receive=lambda e: None, after="query")
        ctx.add_action("Do IP thing", lambda e: None, accepts=[EntityType.IP])
        ctx.add_action("Do anything", lambda e: None)
        ctx.on("log_parsed", lambda fields: RECEIVED.append(fields))


class HalfBroken(Plugin):
    id = "half"
    name = "Half"

    def register(self, ctx):
        ctx.add_action("Orphan", lambda e: None)
        raise RuntimeError("fails after registering an action")


class NoId(Plugin):
    def register(self, ctx):
        pass


RECEIVED = []
bridge = FakeBridge()
reg = PluginRegistry(bridge)
reg.load_builtin([Good, HalfBroken, NoId, Good])
check("good plugin loaded once", [p.plugin.id for p in reg.plugins] == ["good"])
check("failed plugins recorded as errors (half-broken, no id, duplicate id)", len(reg.errors) == 3)
check("half-registered plugin's action rolled back", [a.label for a in reg.actions] == ["Do IP thing", "Do anything"])
ip = Entity(EntityType.IP, "1.2.3.4")
user = Entity(EntityType.USER, "bob")
check("actions filtered by entity type", [a.label for a in reg.actions_for(ip)] == ["Do IP thing", "Do anything"]
      and [a.label for a in reg.actions_for(user)] == ["Do anything"])
check("tabs filtered by entity type", [t.label for t in reg.tabs_accepting(ip)] == ["Good Tab"] and not reg.tabs_accepting(user))
reg.emit("log_parsed", {"src_ip": "1.2.3.4"})
check("events delivered", RECEIVED == [{"src_ip": "1.2.3.4"}])
reg.subscribe("log_parsed", lambda f: 1 / 0)
reg.emit("log_parsed", {})
check("a failing listener is recorded, not raised", any("log_parsed" in w for w, _ in reg.errors))

ctx = reg.plugins[0].ctx
ctx.set_setting("x", 5)
ctx.set_secret("token", "abc")
check("settings namespaced per plugin", bridge.settings == {"good": {"x": 5}} and ctx.get_setting("x") == 5)
check("secrets namespaced per plugin", bridge.secrets == {"plugin.good.token": "abc"})

disabled = PluginRegistry(FakeBridge(), disabled_ids=["good"])
disabled.load_builtin([Good])
check("disabled plugin skipped, not loaded", not disabled.plugins and disabled.skipped == [("good", "Good")])

folder = tempfile.mkdtemp()
os.makedirs(os.path.join(folder, "demo"))
with open(os.path.join(folder, "demo", "helper.py"), "w") as fh:
    fh.write("LABEL = 'Demo action'\n")
with open(os.path.join(folder, "demo", "plugin.py"), "w") as fh:
    fh.write("from alertforge.api import Plugin\nfrom helper import LABEL\n"
             "class Demo(Plugin):\n    id='demo'\n    name='Demo'\n"
             "    def register(self, ctx):\n        ctx.add_action(LABEL, lambda e: None)\n")
with open(os.path.join(folder, "bad.py"), "w") as fh:
    fh.write("import does_not_exist\n")
with open(os.path.join(folder, "_ignored.py"), "w") as fh:
    fh.write("raise SystemExit('should not be imported')\n")
drop = PluginRegistry(FakeBridge())
drop.load_folder(folder)
drop.load_folder(os.path.join(folder, "missing"))
check("folder plugin loaded (and can import its own helper module)", [a.label for a in drop.actions] == ["Demo action"])
check("broken drop-in file recorded, underscore files ignored",
      len(drop.errors) == 1 and drop.errors[0][0].endswith("bad.py"))


# ---------------- ServiceNow search ----------------
# Loaded by file path so this part also runs where tkinter isn't installed
# (importing the alertforge.builtin package pulls in the IR Agent tab's UI).
import importlib.util  # noqa: E402
_spec = importlib.util.spec_from_file_location("sn_plugin", os.path.join(HERE, "alertforge", "builtin", "servicenow.py"))
_sn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_sn)
ServiceNowSearch, normalize_instance, search_url = _sn.ServiceNowSearch, _sn.normalize_instance, _sn.search_url

check("instance name normalized", normalize_instance("acme") == "https://acme.service-now.com"
      and normalize_instance("https://acme.service-now.com/") == "https://acme.service-now.com"
      and normalize_instance("acme.service-now.com") == "https://acme.service-now.com" and normalize_instance("") == "")
check("Next Experience link matches the URL ServiceNow itself produces",
      search_url("acme.service-now.com", "sn_si_incident", "THISISMYSEARCHTERM", view="my_view") ==
      "https://acme.service-now.com/now/nav/ui/classic/params/target/sn_si_incident_list.do%3Fsysparm_query"
      "%3D123TEXTQUERY321%253DTHISISMYSEARCHTERM%26sysparm_first_row%3D1%26sysparm_view%3Dmy_view")
check("classic link is the plain list view",
      search_url("acme", "incident", "10.1.2.3", ui="Classic") ==
      "https://acme.service-now.com/incident_list.do?sysparm_query=123TEXTQUERY321%3D10.1.2.3&sysparm_first_row=1")
check("search term is encoded and can't inject filter conditions or URL parameters",
      search_url("acme", "task", "a b^active=false&x=1", ui="Classic").endswith(
          "123TEXTQUERY321%3Da%20b%20active%3Dfalse%26x%3D1&sysparm_first_row=1"))
check("custom search URL pattern", search_url("acme", "task", "INC0012345", "https://{instance}/textsearch.do?sysparm_search={value}")
      == "https://acme.service-now.com/textsearch.do?sysparm_search=INC0012345")


class SNBridge(FakeBridge):
    opened, infos = [], []

    def open_url(self, url):
        self.opened.append(url)

    def show_message(self, kind, title, message):
        self.infos.append(title)


sn_bridge = SNBridge()
sn_reg = PluginRegistry(sn_bridge)
sn_reg.load_builtin([ServiceNowSearch])
check("ServiceNow action offered for every entity type", [a.label for a in sn_reg.actions_for(user)] == ["Search in ServiceNow"]
      and [a.label for a in sn_reg.actions_for(ip)] == ["Search in ServiceNow"])
sn_bridge.settings["servicenow"] = {"instance": "", "custom_url": ""}
sn_reg.actions[0].run(ip)
check("no instance -> explains instead of opening a broken link", sn_bridge.opened == [] and sn_bridge.infos == ["ServiceNow Not Set Up"])
sn_bridge.settings["servicenow"] = {"instance": "acme"}
sn_reg.actions[0].run(Entity(EntityType.HOST, "INC0012345"))
check("defaults: Security Incidents, Next Experience link", sn_bridge.opened == [
    "https://acme.service-now.com/now/nav/ui/classic/params/target/sn_si_incident_list.do%3Fsysparm_query"
    "%3D123TEXTQUERY321%253DINC0012345%26sysparm_first_row%3D1"])


# ---------------- IR Agent plugin pieces ----------------
try:
    import requests  # noqa: F401
    import tkinter  # noqa: F401
except ImportError as e:
    print(f"[SKIP] IR Agent plugin tests need {e.name} (pip install -r requirements.txt)")
    print("\nALL TESTS PASSED")
    raise SystemExit(0)

from alertforge.builtin.ir_agent import ClientStore, IRAgentPlugin, ENTITY_CATEGORIES  # noqa: E402
from alertforge.builtin.ir_agent import correlation_engine as engine  # noqa: E402

b = FakeBridge()
p = IRAgentPlugin()
store = ClientStore(PluginContext(b, p))
legacy = tempfile.mkdtemp()
with open(os.path.join(legacy, "clients.json"), "w") as fh:
    json.dump({"clients": [{"name": "Acme", "org_id": "o1", "api_key": "K1", "region": "us"},
                           {"name": "NoKey", "org_id": "o2", "api_key": ""}]}, fh)
n, skipped = store.import_from_ir_agent(legacy)
check("import moves clients and skips ones without keys", n == 1 and skipped == ["NoKey"])
check("API key stored as a secret, not in the clients file",
      b.secrets == {"plugin.investigate.key.o1": "K1"} and "K1" not in open(store.path).read())
check("re-import doesn't duplicate", store.import_from_ir_agent(legacy)[0] == 0 and len(store.load()) == 1)
store.set_region("o1", "us3")
check("region saved", store.load()[0]["region"] == "us3")
store.remove("o1")
check("remove deletes client and key", store.load() == [] and b.secrets == {})

reg2 = PluginRegistry(b)
b.settings["investigate"] = {"legacy_folder": legacy}
reg2.load_builtin([IRAgentPlugin])
loaded = reg2.get("investigate")
check("IR Agent plugin registers its Investigate tab after Query",
      loaded is not None and reg2.tabs[0].label == "Investigate" and reg2.tabs[0].after == "query")
check("first run auto-imports the old IR Agent folder", "Imported 1 client" in loaded.plugin.import_note)
check("search categories file seeded in plugin data", os.path.isfile(str(engine.CATEGORIES_FILE))
      and str(engine.CATEGORIES_FILE).startswith(b.data))
check("every entity type maps to real categories",
      all(set(v) <= set(engine.load_categories()["categories"]) for v in ENTITY_CATEGORIES.values()))


class FakeR7:
    api_key, region = "K", "us"

    def get_log_info(self):
        return [{"id": f"l{i}", "name": "Office 365", "logsets_info": [{"name": "Ingress Authentication"}]} for i in range(60)]

    def query_events(self, batch, q, a, b_):
        return []


cancel = threading.Event()
cancel.set()
now = datetime.now(timezone.utc)
try:
    engine.run_correlation(FakeR7(), "bob", now - timedelta(days=1), now, cancel_event=cancel)
    cancelled = False
except engine.SearchCancelled:
    cancelled = True
check("a set cancel_event stops the search with SearchCancelled", cancelled)
check("search without cancel still completes", engine.run_correlation(FakeR7(), "bob", now - timedelta(days=1), now) == [])
html = engine.build_report_html({"name": "A"}, "bob", "hostname/other", now, now, "x", [], back_url=None)
check("report built for AlertForge has no Back to Search link", "Back to Search" not in html)

# ---------------- event times, 4648 hosts, raw cap ----------------
check("event time falls back to epoch-ms timestamp when timestamps.custom is missing",
      engine.event_ts({"timestamp": 1761868960000}) == "2025-10-31T00:02:40.000Z"
      and engine.event_ts({"timestamps": {"custom": "X"}, "timestamp": 1}) == "X" and engine.event_ts({}) == "")
ev4648 = {"timestamps": {"custom": "2026-11-01T00:00:00Z"}, "_log_name": "Asset Authentication / A", "message": json.dumps(
    {"windows_event_code": "4648", "destination_account": "bob@x.com", "destination_asset": "unknown",
     "source_asset_address": "ws-1", "destination_asset_address": "ws-1", "service": "c:\\windows\\system32\\lsass.exe"})}
narr, _ = engine.render_behavioral_narrative(engine.build_behavioral_summary([ev4648]), 1)
check("4648 uses *_address fields and never shows '? -> unknown'", "on ws-1" in narr and "unknown" not in narr and "?" not in narr)
many = [{"timestamps": {"custom": f"2026-11-01T00:00:{i % 60:02d}Z"}, "_log_name": "L / x", "message": "m"} for i in range(engine.RAW_EVENT_LIMIT + 5)]
big = engine.build_report_html({"name": "A"}, "bob", "hostname/other", now, now, "x", many, back_url=None)
check("full report embeds at most RAW_EVENT_LIMIT raw events", big.count("<td class='raw'>") == engine.RAW_EVENT_LIMIT
      and f"{engine.RAW_EVENT_LIMIT} of {len(many)} events" in big)

# ---------------- client report ----------------
from alertforge.builtin.ir_agent import client_report as cr  # noqa: E402


def ev(logset, ts, **fields):
    return {"timestamps": {"custom": ts}, "_log_name": f"{logset} / Contoso", "_logset": logset, "message": json.dumps(fields)}


def m365(ts, op, workload="Exchange", account="bob@contoso.com", **sj):
    return ev("Cloud Service Activity", ts, source_user="Bob Smith", source_account=account, action=op,
              source_json={"Workload": workload, "Operation": op, "UserId": account, **sj})


def signin(ts, result="SUCCESS", city="Seattle", region="WA", country="United States", ip="1.2.3.4", org="Comcast"):
    return ev("Ingress Authentication", ts, user="Bob Smith", account="bob@contoso.com", result=result, source_ip=ip,
              geoip_city=city, geoip_region=region, geoip_country_name=country, geoip_organization=org,
              user_agent="Mozilla/5.0 (Windows NT 10.0) Edg/120", source_json={"Workload": "AzureActiveDirectory"})


cr_events = [
    signin("2026-11-01T08:00:00Z"), signin("2026-11-01T09:00:00Z", city="Tacoma"),
    signin("2026-11-02T03:00:00Z", result="FAILED_BAD_PASSWORD", city="Lagos", region="LA", country="Nigeria", ip="9.9.9.9", org="Some ISP"),
    signin("2026-11-02T04:00:00Z", city="Redmond", org="Microsoft Azure"),
    m365("2026-11-01T10:00:00Z", "MailItemsAccessed"), m365("2026-11-01T10:01:00Z", "Send"),
    m365("2026-11-02T05:00:00Z", "New-InboxRule", Parameters=[{"Name": "Name", "Value": "Move to RSS"}]),
    m365("2026-11-02T05:05:00Z", "AnonymousLinkCreated", workload="OneDrive", ObjectId="https://x/Docs/payroll.xlsx"),
    m365("2026-11-02T05:06:00Z", "FileDownloaded", workload="OneDrive"),
    m365("2026-11-01T11:00:00Z", "Send", account="alice@contoso.com"),   # someone else - must not be described
    ev("Cloud Service Admin Activity", "2026-11-02T06:00:00Z", source_account="admin@contoso.com", target_account="bob@contoso.com", action="RESET_PASSWORD"),
    ev("Unparsed Data", "2026-11-01T12:00:00Z", Operation="TIMailData", Workload="ThreatIntelligence", Verdict="Phish",
       Subject="Invoice overdue", P1Sender="bad@evil.example", LatestDeliveryLocation="Quarantine"),
    ev("Raw Log", "2026-11-01T12:00:00Z", event="email security blob"),
]
cr_info = {"logsets_searched": {k: 1 for k in ("Ingress Authentication", "Cloud Service Activity", "Cloud Service Admin Activity",
                                               "Unparsed Data", "Raw Log")}}
facts = cr.analyze(cr_events, "bob@contoso.com", cr_info)
check("client report: other people's activity excluded and counted", facts["other_people_events"] == 1 and facts["ops"]["Send"] == 1)
found = {name: status for name, status, _ in cr.activity_overview(facts)}
check("client report: activity types found", all(found[k] == "found" for k in (
    "Sign-ins to the account", "Email read or synced", "Email sent", "Inbox rules or mail forwarding changed",
    "Files downloaded", "Files shared", "Changes made to the account by administrators", "Malicious email blocked for the account")))
check("client report: absent activity is 'none found'", found["Email deleted"] == "none")
check("client report: sources not searched say so, never 'none found'",
      found["Security alerts"] == "na" and "Windows security logs cleared" not in found)
cr_html = cr.build_client_report_html("Contoso", "bob@contoso.com", now - timedelta(days=3), now, cr_events, search_info=cr_info)
check("client report contains the summary sections",
      all(x in cr_html for x in ("Account Activity Summary", "Activity found", "Notable events", "Inbox rules created: Move to RSS",
                                 "Public sharing link created for payroll.xlsx", "Invoice overdue", "Emails sent", "Associated entities")))
check("client report is read-only (nothing to edit, no buttons or scripts)",
      "contenteditable" not in cr_html and "<button" not in cr_html and "<script" not in cr_html)
check("client report leaves out raw data, log source names and other people",
      "Contoso / " not in cr_html and "alice@contoso.com" not in cr_html and "email security blob" not in cr_html
      and "<td class='raw'>" not in cr_html)
check("client report notes data-center sign-in locations", "cloud/data-center network" in cr_html)
check("client report is small", len(cr_html) < 100_000)

# ---------------- associated entities ----------------
check("reportable IPs: public only", cr.is_reportable_ip("8.8.8.8") and cr.is_reportable_ip("2a04:4e41::1")
      and not any(cr.is_reportable_ip(x) for x in ("127.0.0.1", "0.0.0.0", "10.1.2.3", "192.168.1.5", "172.16.0.1",
                                                     "100.64.1.1", "169.254.1.1", "fe80::1", "::1", "0.2.6.105",
                                                     "155.0.0.0", "1.0.0.0", "224.0.0.1", "not-an-ip")))
ioc_events = cr_events + [
    m365("2026-11-01T10:02:00Z", "MailItemsAccessed", ClientIPAddress="2603:10b6:806:3cf::5"),
    m365("2026-11-01T10:03:00Z", "FileAccessed", workload="OneDrive", ClientIP="203.0.113.9"),     # documentation range
    m365("2026-11-01T10:04:00Z", "FileAccessed", workload="OneDrive", ClientIP="77.88.99.11"),
    signin("2026-11-01T10:05:00Z", ip="127.0.0.1"),
]
iocs = cr.collect_associated(ioc_events, "bob@contoso.com", cr_info)
check("associated sign-in IPs are the account's public sign-in addresses",
      set(iocs["signin_ips"]) == {"1.2.3.4", "9.9.9.9"} and iocs["signin_ips"]["9.9.9.9"]["failed"] == 1)
check("associated IPs don't include addresses from individual email/file actions", "77.88.99.11" not in str(iocs))
check("associated senders from blocked email", list(iocs["senders"]) == [("bad@evil.example", "")])
full = engine.build_report_html({"name": "Contoso"}, "bob@contoso.com", "email", now, now, "x", ioc_events,
                                search_info=cr_info, back_url=None)
ioc_section = full[full.index('id="associated"'):]
check("full report never calls these indicators of compromise", "Indicators of Compromise" not in full and "IOC" not in full)
check("full report associated-entities appendix: no localhost, no coworkers, no account itself, no internal hosts",
      "127.0.0.1" not in ioc_section and "alice@contoso.com" not in ioc_section and "bob@contoso.com" not in ioc_section
      and "9.9.9.9" in ioc_section and "bad@evil.example" in ioc_section)

check("site plumbing isn't listed as files", not any(cr._is_document(x) for x in ("ByAuthor.aspx", "__siteIcon__.jpg", "jdoe_contoso_com", "SpoSuiteLinks.ashx"))
      and cr._is_document("Payroll Q3.xlsx"))
quiet = cr.analyze([signin("2026-11-01T08:00:00Z")], "bob@contoso.com", {"logsets_searched": {"Ingress Authentication": 1}})
check("client report: quiet account", {n: st for n, st, _ in cr.activity_overview(quiet)}["Sign-ins to the account"] == "found")

shutil.rmtree(b.data, ignore_errors=True)
# ---- Query tab: which queries fit which value ----
from alertforge.queries import entity_values, fill_query, queries_for_entity  # noqa: E402
from parser_core import SEED_QUERY_TEMPLATES, LEGACY_SEED_QUERY_TEMPLATES, CANONICAL_FIELDS  # noqa: E402

starters = [{"syntax": sx, "label": lb, "body": b} for sx, _p, lb, b in SEED_QUERY_TEMPLATES]


def labels_for(etype, value, templates=starters):
    return [t["label"] for t, _q, missing in queries_for_entity(templates, etype, value) if not missing]


def partial_for(etype, value, templates):
    return {t["label"]: missing for t, _q, missing in queries_for_entity(templates, etype, value) if missing}


ev = entity_values(EntityType.EMAIL, "jdoe@contoso.com")
check("email gives user, username, email and its domain",
      ev["user"] == "jdoe@contoso.com" and ev["username"] == "jdoe" and ev["email_domain"] == "contoso.com")
check("DOMAIN\\user gives the short name", entity_values(EntityType.USER, "CONTOSO\\jdoe")["username"] == "jdoe")
check("an MD5 fills {md5} but not {sha256}",
      "md5" in entity_values(EntityType.HASH, "A" * 32) and "sha256" not in entity_values(EntityType.HASH, "a" * 32))
check("a defanged URL fills {url} and {domain}",
      entity_values(EntityType.URL, "hxxps://evil[.]example/a")["domain"] == "evil.example")

ip_labels = labels_for(EntityType.IP, "203.0.113.5")
check("an IP gets IP queries and the any-value searches, never host or user ones",
      "Sign-ins from the IP (SigninLogs)" in ip_labels and "Keyword search [any log set]" in ip_labels
      and "Processes (DeviceProcessEvents)" not in ip_labels and "Sign-ins (SigninLogs)" not in ip_labels)
check("a host gets host queries", "Device details (DeviceInfo)" in labels_for(EntityType.HOST, "ws-0142"))
check("an email gets both user and email queries",
      {"Sign-ins (SigninLogs)", "Email sent or received (EmailEvents)"} <= set(labels_for(EntityType.EMAIL, "jdoe@contoso.com")))
md5_labels = labels_for(EntityType.HASH, "b" * 32)
check("an MD5 skips SHA256-only queries",
      "Processes by MD5 [Endpoint Activity]" in md5_labels and "Processes by SHA256 [Endpoint Activity]" not in md5_labels)
check("a value inside quotes is escaped",
      fill_query('where("{user}")', entity_values(EntityType.USER, 'CONTOSO\\j"doe')) == 'where("CONTOSO\\\\j\\"doe")')
check("a template with no entity placeholder is not listed",
      fill_query("SigninLogs | take 10", entity_values(EntityType.IP, "203.0.113.5")) is None)
check("fill_query (all-or-nothing) refuses a template with an unknown {placeholder}",
      fill_query('X | where A == "{ip}" and B == "{ticket}"', entity_values(EntityType.IP, "203.0.113.5")) is None)
mixed = [{"syntax": "leql", "label": "PID", "body": 'where(hostname = "#host" AND pid = #process_pid)'},
         {"syntax": "kql", "label": "Both", "body": 'X | where Host == "{host}" and Ip == "{ip}"'},
         {"syntax": "kql", "label": "IP only", "body": 'X | where Ip == "{ip}"'}]
check("a query needing a log field the value can't fill is listed, naming what's missing",
      partial_for(EntityType.HOST, "ws-0142", mixed) == {"PID": ["#process_pid"], "Both": ["{ip}"]})
filled_pid = [q for t, q, m in queries_for_entity(mixed, EntityType.HOST, "ws-0142") if t["label"] == "PID"][0]
check("the missing placeholder stays in the query as written",
      filled_pid == 'where(hostname = "ws-0142" AND pid = #process_pid)')
check("a query the value fills nothing of is not listed",
      "IP only" not in [t["label"] for t, _q, _m in queries_for_entity(mixed, EntityType.HOST, "ws-0142")])
check("a '#' in query text that isn't a field is left alone",
      fill_query('X | where A == "{ip}" // see #1234', entity_values(EntityType.IP, "203.0.113.5"))
      == 'X | where A == "203.0.113.5" // see #1234')
legacy = [{"syntax": sx, "label": lb, "body": b} for sx, _p, lb, b in LEGACY_SEED_QUERY_TEMPLATES]
legacy_labels = labels_for(EntityType.EMAIL, "jdoe@contoso.com", legacy)
check("older #field templates still fill from a value",
      "Pivot by User (SigninLogs)" in legacy_labels
      and "Pivot by Source IP (SigninLogs)" in labels_for(EntityType.IP, "203.0.113.5", legacy))
check("an older template that also needs another log field (#result) is listed, needing it",
      partial_for(EntityType.EMAIL, "jdoe@contoso.com", legacy).get("Pivot by Account (Ingress Authentication)") == ["#result"])

# ---- API additions for plugins like the SOP checklist ----
import alertforge.api as api_mod  # noqa: E402
check("api exports the query-filling helpers", {"fill_query", "entity_values"} <= set(api_mod.__all__))
check("PluginContext offers get_raw_log, send_to and list_query_templates",
      all(hasattr(api_mod.PluginContext, n) for n in ("get_raw_log", "send_to", "list_query_templates")))

# ---- Right-click for any value: plain text, web search, ServiceNow ----
from alertforge.builtin import BUILTIN_PLUGINS  # noqa: E402
from alertforge.builtin.web_search import search_url as web_url  # noqa: E402

check("web search URL for each engine, value encoded",
      web_url("evil.exe /c", "Google") == "https://www.google.com/search?q=evil.exe+%2Fc"
      and web_url("x", "DuckDuckGo").startswith("https://duckduckgo.com/?q=x")
      and web_url("a b", "Custom", "https://s.example/?q={value}") == "https://s.example/?q=a+b"
      and web_url("x", "Custom", "https://s.example/") == "")
wb = FakeBridge()
wreg = PluginRegistry(wb)
wreg.load_builtin(BUILTIN_PLUGINS)
check("built-in plugins load cleanly", wreg.errors == [])
txt = Entity(EntityType.TEXT, "svchost.exe")


def menu_labels(ent):
    return [a.label() if callable(a.label) else a.label for a in wreg.actions_for(ent)]


check("plain text gets Copy, web search and ServiceNow, but not VirusTotal or defang",
      menu_labels(txt) == ["Copy value", "Search on Google", "Search in ServiceNow"])
check("plain text isn't offered to Investigate", wreg.tabs_accepting(txt) == [])
check("an IP still gets every action",
      {"Look up on VirusTotal", "Copy defanged", "Search on Google", "Search in ServiceNow"} <= set(menu_labels(ip)))
wb.settings.setdefault("web_search", {})["engine"] = "Bing"
check("the web search menu item follows the engine setting", "Search on Bing" in menu_labels(txt))

# ---- Query tab: unquoted placeholders get quotes ----
from alertforge.queries import fill_query_parts  # noqa: E402
_v = entity_values(EntityType.USER, "Jane Doe")
check("an unquoted placeholder gets quotes, so a value with a space stays one value",
      fill_query_parts("where(account=#account AND result=SUCCESS)", _v)[0]
      == 'where(account="Jane Doe" AND result=SUCCESS)')
check("already-quoted placeholders aren't double-quoted",
      fill_query_parts('where(account ICONTAINS "{username}")', _v)[0] == 'where(account ICONTAINS "Jane Doe")')
check("quotes are added inside lists and after ==",
      fill_query_parts("X | where A == #user", _v)[0] == 'X | where A == "Jane Doe"'
      and fill_query_parts("where(a IN [#user])", _v)[0] == 'where(a IN ["Jane Doe"])')
check("a placeholder inside a /regex/, a path or a longer name is left unquoted",
      fill_query_parts("where(account=/#user/i)", _v)[0] == "where(account=/Jane Doe/i)"
      and fill_query_parts("#host.contoso.com", entity_values(EntityType.HOST, "ws-0142"))[0] == "ws-0142.contoso.com")
check("a value with a quote in it is escaped when quotes are added",
      fill_query_parts("where(u=#user)", entity_values(EntityType.USER, 'a"b'))[0] == 'where(u="a\\"b")')

# ---- Investigate: guessing the client ----
from alertforge.builtin.ir_agent.client_guess import (  # noqa: E402
    ClientHistory, best_guess, guess_client, read_report_entities, searched_and_found, value_clues)
_clients = [{"name": "Contoso Ltd", "org_id": "c"}, {"name": "Fabrikam Health", "org_id": "f"},
            {"name": "Northwind Traders", "org_id": "n"}]
_hd = tempfile.mkdtemp()
_h = ClientHistory(os.path.join(_hd, "h.json"))
_h.record("f", "Fabrikam Health", ["asmith@fabrikam.org", "FABNET\\asmith", "fab-ws-11", "198.51.100.20", "52.96.1.1"])
_h.record("c", "Contoso Ltd", ["jdoe@contoso.com", "ws-0142.corp.contoso.com", "52.96.1.1"])
_L = _h.learned()


def _g(v, ctx=()):
    c, why = best_guess(guess_client(v, _clients, _L, ctx))
    return c["name"] if c else None


check("value_clues splits emails, DOMAIN\\users, FQDNs and host prefixes",
      value_clues("jdoe@contoso.com")["domain"] == "contoso.com" and value_clues("CONTOSO\\jdoe")["netbios"] == "contoso"
      and value_clues("ws-0142.corp.contoso.com")["host_suffix"] == "corp.contoso.com"
      and value_clues("jkrsi-l-11n7q74")["host_prefix"] == "jkrsi")
check("guess: an IP seen in one client's past search", _g("198.51.100.20") == "Fabrikam Health")
check("guess: a new user on a known email domain", _g("bob@fabrikam.org") == "Fabrikam Health")
check("guess: a known Windows domain and host name prefix",
      _g("FABNET\\bob") == "Fabrikam Health" and _g("fab-ws-99") == "Fabrikam Health")
check("guess: the client's name in an email domain", _g("kim@northwindtraders.com") == "Northwind Traders")
check("guess: a value seen equally for two clients picks neither", _g("52.96.1.1") is None)
check("guess: free-mail domains and unknown IPs give no guess", _g("x@gmail.com") is None and _g("192.0.2.1") is None)
check("guess: the Workspace alert's user can point an unknown IP at a client",
      _g("192.0.2.88", ["jdoe@contoso.com"]) == "Contoso Ltd")
check("guess: the Workspace alert never overrides what the value itself shows",
      _g("bob@fabrikam.org", ["jdoe@contoso.com"]) == "Fabrikam Health")
check("a searched entity is only remembered if the search found it",
      searched_and_found("ws-1", ["a@b.com"]) == ["a@b.com"]
      and "jdoe" in searched_and_found("jdoe", ["jdoe@contoso.com"]))
_rep = os.path.join(_hd, "Contoso_Ltd_x.html")
with open(_rep, "w") as fh:
    fh.write('<div class="subtitle">Contoso Ltd &middot; jdoe@contoso.com (email)</div>\n'
             '<details class="report-section" id="entities" open>\n<tr><td>jdoe@contoso.com</td><td>4</td></tr>\n'
             '<tr><td>203.0.113.50</td><td>2</td></tr>\n<details class="report-section" id="sources" open>\n'
             '<tr><td>not-an-entity@x.com</td><td>1</td></tr>\n')
check("old reports are read for client, entity and the entity tables only",
      read_report_entities(_rep) == ("Contoso Ltd", "jdoe@contoso.com", ["jdoe@contoso.com", "203.0.113.50"]))
_h2 = ClientHistory(os.path.join(_hd, "h2.json"))
check("scanning reports learns from each file once",
      _h2.scan_reports(_hd, _clients) == 1 and _h2.scan_reports(_hd, _clients) == 0
      and "203.0.113.50" in _h2.data["clients"]["c"]["entities"])

# ---- IP location lookup ----
from alertforge.builtin.web_search import ip_lookup_url, is_public_ip  # noqa: E402
check("IP location URL defaults to iplocation.net",
      ip_lookup_url("172.179.190.169") == "https://www.iplocation.net/ip-lookup?query=172.179.190.169"
      and ip_lookup_url("2001:4860::8888", "https://ipinfo.io/{value}") == "https://ipinfo.io/2001:4860::8888"
      and ip_lookup_url("1.2.3.4", "https://x.example/") == "")
check("private and reserved IPs aren't looked up",
      is_public_ip("172.179.190.169") and not is_public_ip("10.1.2.3") and not is_public_ip("192.168.1.5")
      and not is_public_ip("127.0.0.1") and not is_public_ip("not-an-ip"))
check("Look up IP location is offered for IPs only",
      "Look up IP location" in menu_labels(ip) and "Look up IP location" not in menu_labels(txt))

# ---- several values in one field / one highlighted block ----
from alertforge.entities import entities_from_field, entities_in_text  # noqa: E402
_many = entities_from_field("src_ip", "203.0.113.5; 198.51.100.7; 2001:db8::1")
check("a field holding several IPs gives one entity per IP",
      [(e.type, e.value) for e in _many] == [("ip", "203.0.113.5"), ("ip", "198.51.100.7"), ("ip", "2001:db8::1")])
check("a single value is still one entity", [e.value for e in entities_from_field("src_ip", "203.0.113.5")] == ["203.0.113.5"])
check("an entity-table account (a display name) is a user",
      [(e.type, e.value) for e in entities_from_field("entity_accounts", "Jane Doe; Kim Lee")] == [("user", "Jane Doe"), ("user", "Kim Lee")])
check("a highlighted entity table gives each value with its type",
      [(e.type, e.value) for e in entities_in_text("Entity\tEntity type\n203.0.113.5\tIp\nJane Doe\tAccount\nws-1\tHost")]
      == [("ip", "203.0.113.5"), ("user", "Jane Doe"), ("host", "ws-1")])
check("a highlighted list of IPs / emails (lines, commas or semicolons) splits into values",
      [e.value for e in entities_in_text("203.0.113.5\n198.51.100.7, bob@contoso.com; 203.0.113.5")]
      == ["203.0.113.5", "198.51.100.7", "bob@contoso.com"])
check("a highlighted sentence is not a list", entities_in_text("User jdoe signed in from 203.0.113.5 and 198.51.100.7") == [])

# --- one query for several values ---
from alertforge.queries import fill_query_multi, queries_for_entities  # noqa: E402
_ips = ["203.0.113.5", "2001:db8::1"]
_mv = {"ip": _ips}
check("several IPs: KQL == becomes in (...)",
      fill_query_multi('T | where IPAddress == "{ip}"', _mv)[0] == 'T | where IPAddress in ("203.0.113.5", "2001:db8::1")')
check("several IPs: =~ / has / != become in~ / has_any / !in",
      fill_query_multi('A =~ "{ip}" and B has "{ip}" and C != "{ip}"', _mv)[0]
      == 'A in~ ("203.0.113.5", "2001:db8::1") and B has_any ("203.0.113.5", "2001:db8::1") and C !in ("203.0.113.5", "2001:db8::1")')
check("several values: other KQL operators are or-ed, keeping text around the placeholder",
      fill_query_multi('| where U startswith "{username}@"', {"username": ["jdoe", "asmith"]})[0]
      == '| where (U startswith "jdoe@" or U startswith "asmith@")')
check("several values: KQL search lists them",
      fill_query_multi('search "{value}"', {"value": _ips})[0] == 'search "203.0.113.5" or "2001:db8::1"')
check("several IPs: LEQL = becomes IN [...]",
      fill_query_multi('where(source_ip = "{ip}") groupby(account)', _mv, "leql")[0]
      == 'where(source_ip IN ["203.0.113.5", "2001:db8::1"]) groupby(account)')
check("several users: LEQL ICONTAINS is OR-ed, without doubling where(...)'s brackets",
      fill_query_multi('where(account ICONTAINS "{username}")', {"username": ["jdoe", "asmith"]}, "leql")[0]
      == 'where(account ICONTAINS "jdoe" OR account ICONTAINS "asmith")'
      and fill_query_multi('where(account ICONTAINS #username AND result != "SUCCESS")',
                           {"username": ["jdoe", "asmith"]}, "leql")[0]
      == 'where((account ICONTAINS "jdoe" OR account ICONTAINS "asmith") AND result != "SUCCESS")')
check("one value in the list fills as usual; an unhandled spot is left and reported",
      fill_query_multi('A == "{ip}"', {"ip": ["1.2.3.4"]})[0] == 'A == "1.2.3.4"'
      and fill_query_multi('let x = strcat("{ip}", "/32");', _mv)[2] == ["{ip}"])
_tm = [{"label": "Mail", "syntax": "kql", "body": 'E | where Sender =~ "{email}"'},
       {"label": "Acct", "syntax": "kql", "body": 'L | where AccountName =~ "{username}"'}]
_found = {t["label"]: q for t, q, _m in queries_for_entities(_tm, EntityType.USER, ["jdoe@contoso.com", "Jane Doe"])}
check("All-values queries skip a placeholder only one value has (one email among names)",
      "Mail" not in _found and _found["Acct"] == 'L | where AccountName in~ ("jdoe", "Jane Doe")')

print("\nALL TESTS PASSED")
