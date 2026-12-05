"""Client report for an IR Agent search: an activity summary built only from
Rapid7 data.

Its purpose is to show what was done with the searched account across every
monitored source in the period - i.e. the actions that would have been
available to, or taken by, an attacker if the account was compromised:
how and where it was accessed, what email was read, sent, deleted or
redirected, which files were opened, downloaded or shared, what changed on
the account, and the entities associated with it (sign-in IPs, senders of
blocked mail).

It is a data summary, not an analyst write-up: nothing in it is editable and
it makes no recommendations. It covers only the account's own activity
(records that merely mention it, like mail someone else sent, are counted
but not described) and leaves out raw logs and log source names.

`collect_associated()` is shared with the full report's Associated Entities
appendix. These are not labelled indicators of compromise: nothing in the
data says an address or sender was used by an attacker.
"""

import html
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime

from . import correlation_engine as engine

esc = html.escape

# ---- what Rapid7 log sets mean, in client terms ----
SIGNIN_LOGSETS = {"ingress authentication"}
SSO_LOGSETS = {"sso authentication"}
COMPUTER_LOGSETS = {"asset authentication"}
M365_LOGSETS = {"cloud service activity"}
ADMIN_LOGSETS = {"cloud service admin activity", "active directory admin activity"}
ALERT_LOGSETS = {"third party alert", "advanced malware alert", "virus alert", "ids alert"}
LOG_CLEARING_LOGSETS = {"windows event log deletion"}
RAW_LOGSETS = {"raw log", "unparsed data"}

DATA_SOURCE_LABELS = {
    "ingress authentication": "Cloud sign-ins (Microsoft 365 / Entra ID and other identity providers)",
    "sso authentication": "Single sign-on to business applications",
    "cloud service activity": "Microsoft 365 activity (email, files, Teams and other apps)",
    "cloud service admin activity": "Administrative changes in Microsoft 365",
    "active directory admin activity": "Administrative changes in Active Directory",
    "asset authentication": "Sign-ins to company computers and servers",
    "file access activity": "File server access",
    "file modification activity": "File server changes",
    "third party alert": "Security alerts from protection tools",
    "advanced malware alert": "Malware alerts",
    "virus alert": "Antivirus alerts",
    "ids alert": "Network intrusion alerts",
    "ids": "Network intrusion detection",
    "windows event log deletion": "Windows security log clearing",
    "firewall activity": "Firewall traffic",
    "dns query": "DNS lookups",
    "web proxy activity": "Web traffic",
    "vpn session": "VPN connections",
    "dhcp lease": "Network address assignments",
    "host to ip observations": "Device network addresses",
    "endpoint activity": "Programs run on company computers",
    "raw log": "Other security tools (e.g. email security, Microsoft Defender)",
    "unparsed data": "Other security tools (e.g. email security, Microsoft Defender)",
}

# Microsoft 365 operations -> (group, plain-language label)
OPERATIONS = {
    "MailItemsAccessed": ("Email", "Messages opened or synced to a device"),
    "Send": ("Email", "Emails sent"),
    "SendAs": ("Email", "Emails sent as another mailbox"),
    "SendOnBehalf": ("Email", "Emails sent on behalf of another mailbox"),
    "Update": ("Email", "Messages updated (e.g. marked read, flagged)"),
    "AttachmentAccess": ("Email", "Attachments opened"),
    "MoveToDeletedItems": ("Email", "Messages moved to Deleted Items"),
    "SoftDelete": ("Email", "Messages deleted"),
    "HardDelete": ("Email", "Messages permanently deleted"),
    "Move": ("Email", "Messages moved between folders"),
    "Create": ("Email", "Items created (drafts, calendar entries)"),
    "New-InboxRule": ("Email", "Inbox rules created"),
    "Set-InboxRule": ("Email", "Inbox rules changed"),
    "Remove-InboxRule": ("Email", "Inbox rules removed"),
    "UpdateInboxRules": ("Email", "Inbox rules changed"),
    "Set-Mailbox": ("Email", "Mailbox settings changed"),
    "FileAccessed": ("Files", "Files opened"),
    "FileAccessedExtended": ("Files", "Files opened"),
    "FilePreviewed": ("Files", "Files previewed"),
    "FileModified": ("Files", "Files edited"),
    "FileModifiedExtended": ("Files", "Files edited"),
    "FileUploaded": ("Files", "Files uploaded"),
    "FileSyncUploadedFull": ("Files", "Files uploaded (sync)"),
    "FileDownloaded": ("Files", "Files downloaded"),
    "FileSyncDownloadedFull": ("Files", "Files downloaded (sync)"),
    "FileRecycled": ("Files", "Files deleted"),
    "FileDeleted": ("Files", "Files deleted"),
    "FolderCreated": ("Files", "Folders created"),
    "SharingSet": ("Files", "Files or folders shared"),
    "SharingLinkCreated": ("Files", "Sharing links created"),
    "CompanyLinkCreated": ("Files", "Company-wide sharing links created"),
    "AnonymousLinkCreated": ("Files", "Public 'anyone with the link' links created"),
    "AddedToSecureLink": ("Files", "People added to sharing links"),
    "AddedToSharingLink": ("Files", "People added to sharing links"),
    "SharingInvitationCreated": ("Files", "Sharing invitations sent"),
    "MessageSent": ("Teams", "Teams messages sent"),
    "TeamsSessionStarted": ("Teams", "Teams sessions started"),
    "MeetingParticipantDetail": ("Teams", "Teams meetings joined"),
    "ViewReport": ("Other apps", "Power BI reports viewed"),
    "CopilotInteraction": ("Other apps", "Copilot interactions"),
    "CrmDefaultActivity": ("Other apps", "Dynamics 365 (CRM) activity"),
}
WORKLOAD_GROUPS = {"exchange": "Email", "onedrive": "Files", "sharepoint": "Files", "microsoftteams": "Teams"}
OTHER_LABEL = {"Email": "Other email activity", "Files": "Other file activity", "Teams": "Other Teams activity"}
WORKLOAD_NAMES = {"crm": "Dynamics 365 (CRM)", "powerbi": "Power BI", "powerplatform": "Power Platform",
                  "copilot": "Copilot", "azureactivedirectory": "Entra ID (sign-in/account)", "yammer": "Viva Engage",
                  "microsoftforms": "Forms", "microsoftflow": "Power Automate", "microsoftstream": "Stream",
                  "planner": "Planner", "project": "Project", "securitycompliancecenter": "Security & Compliance"}
# Internet providers that are data centers or privacy relays: the "location"
# is where that service runs, not where the person is.
CLOUD_PROVIDER_HINTS = ("microsoft", "azure", "amazon", "aws", "google", "digitalocean", "oracle", "linode",
                        "ovh", "hetzner", "cloudflare", "akamai", "private relay", "zscaler")
INBOX_RULE_OPS = {"New-InboxRule", "Set-InboxRule", "Remove-InboxRule", "UpdateInboxRules",
                  "Enable-InboxRule", "Disable-InboxRule"}
FORWARDING_OPS = {"Set-Mailbox"}
PUBLIC_SHARE_OPS = {"AnonymousLinkCreated"}
SHARE_OPS = {"SharingSet", "SharingLinkCreated", "CompanyLinkCreated", "AddedToSecureLink",
             "AddedToSharingLink", "SharingInvitationCreated"}
DOWNLOAD_OPS = {"FileDownloaded", "FileSyncDownloadedFull"}
MAIL_DELETE_OPS = {"SoftDelete", "HardDelete", "MoveToDeletedItems"}
ALERT_TITLE_FIELDS = ("alert_name", "title", "name", "rule_name", "detection_name", "threat", "signature",
                      "alert_type", "description")

TIMELINE_LIMIT = 80



def _lower(v):
    return str(v or "").strip().lower()


def _ls(ev):
    return _lower(engine.event_logset(ev))


def _fmt_time(ts: str) -> str:
    if not ts:
        return ""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y %I:%M %p").replace(" 0", " ") + " UTC"
    except ValueError:
        return ts


def _fmt_day(day: str) -> str:
    try:
        return datetime.strptime(day, "%Y-%m-%d").strftime("%b %d").replace(" 0", " ")
    except ValueError:
        return day


def _device(ua: str) -> str:
    """Rough 'OS - app' label from a user agent string."""
    u = ua or ""
    ul = u.lower()
    if not u:
        return ""
    if "iphone" in ul or "ipad" in ul or "ios" in ul:
        os_ = "iPhone/iPad"
    elif "android" in ul:
        os_ = "Android"
    elif "mac os" in ul or "macintosh" in ul:
        os_ = "Mac"
    elif "windows" in ul:
        os_ = "Windows"
    elif "linux" in ul:
        os_ = "Linux"
    else:
        os_ = "Other device"
    for needle, app in (("outlook", "Outlook"), ("teams", "Teams"), ("edg/", "Edge"), ("edge", "Edge"),
                        ("chrome", "Chrome"), ("firefox", "Firefox"), ("safari", "Safari"),
                        ("python", "Script / automation"), ("curl", "Script / automation"),
                        ("okhttp", "Mobile app"), ("dalvik", "Mobile app")):
        if needle in ul:
            return f"{os_} - {app}"
    return f"{os_} - other app"


def _friendly_result(result: str) -> str:
    r = (result or "").replace("_", " ").strip().lower()
    return r[:1].upper() + r[1:] if r else "Unknown reason"


def _cloud_note(org):
    o = (org or "").lower()
    if "relay" in o:
        return "privacy relay - location is approximate"
    if any(h in o for h in CLOUD_PROVIDER_HINTS):
        return "cloud/data-center network - often an app or service, not the person's location"
    return ""


def _place(city, region, country):
    parts = [p for p in (city, region) if p]
    label = ", ".join(parts)
    return f"{label} ({country})" if label and country else (label or country or "Unknown location")


class _Subject:
    """Decides which events are the searched account's own activity, so the
    client report doesn't describe other people (e.g. someone who emailed
    them) as if it were this account."""

    def __init__(self, entity, events):
        e = _lower(entity)
        self.entity = e
        self.local = e.split("\\")[-1].split("@")[0]
        self.aliases = set()
        self.user_mode = False
        for ev in events:
            p = engine._parse_event_message(ev) or {}
            if self.account_matches(self._account(p)):
                self.user_mode = True
                for k in ("user", "source_user", "destination_user"):
                    if p.get(k) and _lower(p[k]) not in engine.IGNORE_VALUES:
                        self.aliases.add(_lower(p[k]))

    @staticmethod
    def _account(p):
        sj = p.get("source_json") if isinstance(p.get("source_json"), dict) else {}
        return _lower(p.get("account") or p.get("source_account") or p.get("destination_account") or sj.get("UserId"))

    def account_matches(self, acct):
        if not acct:
            return False
        if acct == self.entity:
            return True
        name = acct.split("\\")[-1].split("@")[0]
        return bool(self.local) and name == self.local and ("@" not in self.entity or "@" not in acct)

    def is_own(self, p):
        """True if this parsed event is the subject's own activity."""
        if not self.user_mode:
            return True
        acct = self._account(p)
        if acct:
            return self.account_matches(acct)
        names = {_lower(p.get(k)) for k in ("user", "source_user", "destination_user")} - {""}
        return bool(names & self.aliases)

    def is_target(self, p):
        return self.user_mode and (self.account_matches(_lower(p.get("target_account")))
                                   or _lower(p.get("target_user")) in self.aliases)




# ---------------- IP address hygiene (shared with the full report's appendix) ----------------

def is_reportable_ip(value: str) -> bool:
    """True only for a real, public IP address worth listing as an
    associated entity: drops private/internal, loopback, link-local, CGNAT,
    reserved and documentation ranges, 0.0.0.0-style placeholders and
    network-address junk (x.y.0.0) that free-text scanning picks up."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    if not ip.is_global or ip.is_multicast:
        return False
    if ip.version == 4 and ip.packed[2:] == b"\x00\x00":
        return False
    return True


def _item_name(sj):
    name = sj.get("SourceFileName") or str(sj.get("ObjectId") or "").replace("\\", "/").rsplit("/", 1)[-1]
    return str(name)[:150]


_SITE_PLUMBING_EXT = {"aspx", "ashx", "asmx", "js", "css", "json", "svc", "axd", "html", "htm"}


def _is_document(name: str) -> bool:
    """False for SharePoint/OneDrive page and site plumbing (ByAuthor.aspx,
    __siteIcon__.jpg, the OneDrive root folder) that shows up as "files"."""
    if not name or name.startswith("__") or "." not in name:
        return False
    return name.rsplit(".", 1)[-1].lower() not in _SITE_PLUMBING_EXT


def _sent_subject(sj):
    item = sj.get("Item") if isinstance(sj.get("Item"), dict) else {}
    return str(item.get("Subject") or "")[:150]


def _accessed_message_ids(sj):
    ids = []
    for folder in sj.get("Folders") or []:
        if isinstance(folder, dict):
            for item in folder.get("FolderItems") or []:
                if isinstance(item, dict):
                    ids.append(item.get("InternetMessageId") or item.get("Id") or "")
    return [i for i in ids if i]


def analyze(events, entity, search_info=None):
    """Collect everything the report shows. Pure data - no HTML."""
    subject = _Subject(entity, events)
    searched = {_lower(k) for k in (search_info or {}).get("logsets_searched", {})} or {_ls(ev) for ev in events}

    f = {
        "user_mode": subject.user_mode, "searched": searched,
        "signins": [], "sso_apps": Counter(), "computers": Counter(),
        "ops": Counter(), "workload_ops": Counter(), "rule_changes": [], "forwarding": [], "public_links": [],
        "shares": [], "downloads": Counter(), "files_touched": Counter(), "sent": [], "messages_accessed": set(),
        "mail_deletes": 0, "hard_deletes": 0, "deletes_by_day": Counter(), "downloads_by_day": Counter(),
        "admin_changes": [], "alerts": [], "log_clearing": [], "phish": [], "other_security_tools": Counter(),
        "hashes": Counter(),
        "own_events": 0, "other_people_events": 0, "by_day": Counter(), "failed_by_day": Counter(),
    }

    for ev in events:
        ls = _ls(ev)
        ts = engine.event_ts(ev)
        day = ts[:10]
        p = engine._parse_event_message(ev) or {}
        sj = p.get("source_json") if isinstance(p.get("source_json"), dict) else {}

        if ls in RAW_LOGSETS:
            # Microsoft Defender email threat data arrives as "Unparsed Data".
            op = p.get("Operation") or sj.get("Operation")
            if op == "TIMailData" or _lower(p.get("Workload")) == "threatintelligence":
                f["phish"].append({
                    "ts": ts, "verdict": p.get("Verdict") or "Malicious", "subject": str(p.get("Subject") or "")[:150],
                    "sender": p.get("P1Sender") or p.get("P2Sender") or "", "sender_ip": p.get("SenderIp") or "",
                    "action": p.get("LatestDeliveryLocation") or p.get("DeliveryAction") or "",
                })
            else:
                f["other_security_tools"][engine_log_name(ev)] += 1
            continue

        if ls in ADMIN_LOGSETS and (subject.is_target(p) or not subject.user_mode):
            f["admin_changes"].append({
                "ts": ts, "who": p.get("source_account") or p.get("source_user") or "an administrator",
                "what": _friendly_result(p.get("action") or sj.get("Operation") or "change"),
            })
            continue
        if ls in ALERT_LOGSETS:
            title = next((str(p[k]) for k in ALERT_TITLE_FIELDS if p.get(k)), "") or engine_log_name(ev)
            f["alerts"].append({"ts": ts, "title": title[:200]})
            continue
        if ls in LOG_CLEARING_LOGSETS:
            host = engine._known(p.get("asset"), p.get("hostname"), p.get("source_asset"), p.get("source_asset_address"))
            f["log_clearing"].append({"ts": ts, "host": host})
            continue

        if not subject.is_own(p):
            f["other_people_events"] += 1
            continue
        f["own_events"] += 1
        if day:
            f["by_day"][day] += 1
        for k, v in p.items():
            if any(h in k.lower() for h in ("sha256", "sha1", "md5")) and isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]{32,64}", v):
                f["hashes"][v.lower()] += 1

        if ls in SIGNIN_LOGSETS:
            loc = engine.extract_location(p) or {}
            f["signins"].append({
                "ts": ts, "ok": _lower(p.get("result")) in ("", "success"), "result": p.get("result") or "",
                "ip": p.get("source_ip") or sj.get("ClientIP") or "",
                "city": loc.get("city", ""), "region": loc.get("region", ""), "country": loc.get("country", ""),
                "org": p.get("geoip_organization") or "", "device": _device(p.get("user_agent", "")),
            })
            if not f["signins"][-1]["ok"] and day:
                f["failed_by_day"][day] += 1
        elif ls in SSO_LOGSETS:
            f["sso_apps"][p.get("service") or "Unknown application"] += 1
        elif ls in COMPUTER_LOGSETS:
            host = engine._known(p.get("destination_asset"), p.get("destination_asset_address"), p.get("source_asset_address"))
            if host:
                f["computers"][host] += 1
        elif ls in M365_LOGSETS:
            op = sj.get("Operation") or p.get("action") or ""
            f["ops"][op] += 1
            f["workload_ops"][(sj.get("Workload") or "", op)] += 1
            group = OPERATIONS.get(op, (WORKLOAD_GROUPS.get(_lower(sj.get("Workload")), ""), ""))[0]
            if op == "MailItemsAccessed":
                f["messages_accessed"].update(_accessed_message_ids(sj))
            elif op in ("Send", "SendAs", "SendOnBehalf"):
                f["sent"].append({"ts": ts, "subject": _sent_subject(sj), "how": OPERATIONS[op][1]})
            elif op in INBOX_RULE_OPS:
                f["rule_changes"].append({"ts": ts, "op": OPERATIONS.get(op, ("", op))[1], "item": _rule_name(sj)})
            elif op in FORWARDING_OPS:
                f["forwarding"].append({"ts": ts, "detail": _forwarding_detail(sj)})
            elif op in PUBLIC_SHARE_OPS:
                f["public_links"].append({"ts": ts, "item": _item_name(sj)})
            elif op in SHARE_OPS:
                f["shares"].append({"ts": ts, "op": OPERATIONS[op][1], "item": _item_name(sj),
                                    "with": "", "ip": sj.get("ClientIP") or ""})
            elif op in DOWNLOAD_OPS:
                f["downloads"][_item_name(sj)] += 1
                f["downloads_by_day"][day] += 1
            elif op in MAIL_DELETE_OPS:
                f["mail_deletes"] += 1
                f["deletes_by_day"][day] += 1
                if op == "HardDelete":
                    f["hard_deletes"] += 1
            elif group == "Files" and _is_document(_item_name(sj)):
                f["files_touched"][_item_name(sj)] += 1
    return f


def engine_log_name(ev):
    name = ev.get("_log_name", "")
    return name.split(" / ", 1)[-1] if " / " in name else name or "Unknown source"


def _rule_name(sj):
    for prm in sj.get("Parameters") or []:
        if isinstance(prm, dict) and prm.get("Name") in ("Name", "Identity"):
            return str(prm.get("Value", ""))[:120]
    return str(sj.get("ObjectId") or "")[:120]


def _forwarding_detail(sj):
    for prm in sj.get("Parameters") or []:
        if isinstance(prm, dict) and "forward" in str(prm.get("Name", "")).lower():
            return f"{prm.get('Name')}: {prm.get('Value')}"[:160]
    return "Mailbox settings changed"


# ---------------- associated entities ----------------

def collect_associated(events=None, entity="", search_info=None, facts=None):
    """Entities tied to the searched account - not every value that
    appears somewhere in the logs:
      signin_ips   public IPs the account signed in from (with location,
                   provider, success/failure counts)
      senders      malicious emails blocked for the account (sender, IP)
      hashes       file hashes in the account's own activity
    Excluded on purpose: private/internal and loopback addresses, 0.0.0.0
    placeholders, the account itself, coworkers and other people in the
    mail, internal host names - and the "client IP" on individual
    email/file/app actions: tested against real data, those are almost all
    Microsoft and other cloud-service addresses, not the person."""
    f = facts if facts is not None else analyze(events, entity, search_info)
    signin_ips = {}
    for s in f["signins"]:
        if not is_reportable_ip(s["ip"]):
            continue
        rec = signin_ips.setdefault(s["ip"], {"ok": 0, "failed": 0, "place": _place(s["city"], s["region"], s["country"]),
                                              "org": s["org"], "first": s["ts"], "last": s["ts"]})
        rec["ok" if s["ok"] else "failed"] += 1
        rec["first"] = min(rec["first"] or s["ts"], s["ts"])
        rec["last"] = max(rec["last"], s["ts"])
    senders = {}
    for x in f["phish"]:
        key = (x["sender"], x["sender_ip"] if is_reportable_ip(x["sender_ip"]) else "")
        rec = senders.setdefault(key, {"n": 0, "subjects": [], "verdict": x["verdict"]})
        rec["n"] += 1
        if x["subject"] and x["subject"] not in rec["subjects"]:
            rec["subjects"].append(x["subject"])
    return {"signin_ips": signin_ips, "senders": senders, "hashes": dict(f["hashes"])}


def associated_tables_html(iocs, table_class="", empty_class="none"):
    """Associated entities as HTML tables (used by both reports)."""
    parts = []
    if iocs["signin_ips"]:
        rows = [[esc(ip), esc(v["place"]), esc(v["org"] or "-") + (f"<div class='small'>{esc(_cloud_note(v['org']))}</div>" if _cloud_note(v["org"]) else ""),
                 str(v["ok"]), str(v["failed"]), esc(_fmt_time(v["first"])), esc(_fmt_time(v["last"]))]
                for ip, v in sorted(iocs["signin_ips"].items(), key=lambda kv: -(kv[1]["ok"] + kv[1]["failed"]))]
        parts.append("<h3>IP addresses used to sign in</h3>"
                     + _table(["IP address", "Location (estimated)", "Internet provider", "Successful", "Failed", "First seen", "Last seen"], rows, table_class))
    if iocs["senders"]:
        rows = [[esc(sender or "-"), esc(ip or "-"), str(v["n"]), esc(v["verdict"]), esc("; ".join(v["subjects"][:3]))]
                for (sender, ip), v in sorted(iocs["senders"].items(), key=lambda kv: -kv[1]["n"])]
        parts.append("<h3>Senders of email blocked as malicious</h3>"
                     "<p class='small'>Verdict from the email security service; the messages were blocked or quarantined.</p>"
                     + _table(["Sender", "Sending IP", "Emails", "Verdict", "Subjects"], rows, table_class))
    if iocs["hashes"]:
        rows = [[esc(h), str(n)] for h, n in sorted(iocs["hashes"].items(), key=lambda kv: -kv[1])[:50]]
        parts.append("<h3>File hashes</h3>" + _table(["Hash", "Seen"], rows, table_class))
    if not parts:
        return f"<p class='{empty_class}'>No associated public IP addresses, blocked senders or file hashes were found for this period.</p>"
    return ("<p class='small'>Values that appear in this account's own records for the period. Being listed here does "
            "not mean an address or sender was malicious or was used by an attacker.</p>"
            + "".join(parts)) + ("<p class='small'>IP addresses come from the account's sign-in records. Not listed: "
                             "private/internal and loopback addresses, placeholder addresses (e.g. 0.0.0.0), the addresses "
                             "recorded on individual email and file actions (almost all Microsoft and cloud-service servers), "
                             "the account itself, and other people who appear in its email.</p>")


# ---------------- activity overview ----------------

FOUND, NONE_FOUND, NOT_SEARCHED = "found", "none", "na"
STATUS_LABEL = {FOUND: ("●", "Found"), NONE_FOUND: ("–", "None found"), NOT_SEARCHED: ("–", "Not in data searched")}


def activity_overview(f):
    """[(activity type, status, what the data shows)] - a neutral summary of
    which kinds of actions appear in the data."""
    s = f["searched"]
    out = []
    signins = f["signins"]
    if SIGNIN_LOGSETS & s:
        if signins:
            failed = sum(1 for x in signins if not x["ok"])
            places = {_place(x["city"], x["region"], x["country"]) for x in signins}
            countries = sorted({x["country"] for x in signins if x["country"]})
            out.append(("Sign-ins to the account", FOUND,
                        f"{len(signins)} sign-ins ({len(signins) - failed} successful, {failed} failed) from "
                        f"{len(places)} location(s) in {', '.join(countries) or 'unknown countries'}."))
        else:
            out.append(("Sign-ins to the account", NONE_FOUND, "No cloud sign-ins recorded."))
    else:
        out.append(("Sign-ins to the account", NOT_SEARCHED, ""))
    if M365_LOGSETS & s:
        n_read = len(f["messages_accessed"]) or f["ops"]["MailItemsAccessed"]
        out.append(("Email read or synced", FOUND if n_read else NONE_FOUND,
                    f"{n_read:,} message(s) opened or synced to a device." if n_read else ""))
        out.append(("Email sent", FOUND if f["sent"] else NONE_FOUND,
                    f"{len(f['sent']):,} message(s) sent from the account." if f["sent"] else ""))
        out.append(("Inbox rules or mail forwarding changed", FOUND if (f["rule_changes"] or f["forwarding"]) else NONE_FOUND,
                    f"{len(f['rule_changes'])} inbox rule change(s), {len(f['forwarding'])} mailbox setting change(s)."
                    if (f["rule_changes"] or f["forwarding"]) else ""))
        out.append(("Email deleted", FOUND if f["mail_deletes"] else NONE_FOUND,
                    f"{f['mail_deletes']:,} message(s) deleted ({f['hard_deletes']} permanently)." if f["mail_deletes"] else ""))
        n_files = sum(f["files_touched"].values())
        out.append(("Files opened or edited", FOUND if n_files else NONE_FOUND,
                    f"{n_files:,} action(s) on {len(f['files_touched']):,} file(s)." if n_files else ""))
        n_dl = sum(f["downloads"].values())
        out.append(("Files downloaded", FOUND if n_dl else NONE_FOUND,
                    f"{n_dl:,} download(s) of {len(f['downloads']):,} file(s)." if n_dl else ""))
        out.append(("Files shared", FOUND if (f["shares"] or f["public_links"]) else NONE_FOUND,
                    f"{len(f['shares'])} sharing action(s); {len(f['public_links'])} public 'anyone with the link' link(s)."
                    if (f["shares"] or f["public_links"]) else ""))
    else:
        out.append(("Email and file activity", NOT_SEARCHED, ""))
    if COMPUTER_LOGSETS & s:
        out.append(("Company computers signed in to", FOUND if f["computers"] else NONE_FOUND,
                    ", ".join(f"{h} ({n})" for h, n in f["computers"].most_common(5)) if f["computers"] else ""))
    if ADMIN_LOGSETS & s:
        out.append(("Changes made to the account by administrators", FOUND if f["admin_changes"] else NONE_FOUND,
                    f"{len(f['admin_changes'])} change(s) by " + ", ".join(sorted({c['who'] for c in f['admin_changes']})) + "."
                    if f["admin_changes"] else ""))
    out.append(("Security alerts", (FOUND if f["alerts"] else NONE_FOUND) if ALERT_LOGSETS & s else NOT_SEARCHED,
                f"{len(f['alerts'])} alert(s)." if f["alerts"] else ""))
    if LOG_CLEARING_LOGSETS & s:
        out.append(("Windows security logs cleared", FOUND if f["log_clearing"] else NONE_FOUND,
                    f"{len(f['log_clearing'])} time(s)." if f["log_clearing"] else ""))
    if f["phish"] or (RAW_LOGSETS & s):
        out.append(("Malicious email blocked for the account", FOUND if f["phish"] else NONE_FOUND,
                    f"{len(f['phish'])} message(s) blocked or quarantined before delivery." if f["phish"] else ""))
    return out


def timeline(f):
    """Notable events only, oldest first: [(ts, highlight, text)]. highlight
    marks sign-in failures, rule/forwarding changes, public links, alerts and
    log clearing - the actions that matter most in a compromise."""
    items = []
    seen_places = set()
    failed_groups = defaultdict(list)
    for s in sorted(f["signins"], key=lambda x: x["ts"]):
        place = _place(s["city"], s["region"], s["country"])
        if s["ok"] and place not in seen_places:
            if seen_places:
                note = _cloud_note(s["org"])
                items.append((s["ts"], False, f"First sign-in from {place}"
                              + (f" via {s['org']}" if s["org"] else "") + (f" (IP {s['ip']})" if s["ip"] else "")
                              + (f" - {note}" if note else "")))
            seen_places.add(place)
        if not s["ok"]:
            failed_groups[(s["ts"][:10], place)].append(s)
    for (_day, place), group in failed_groups.items():
        n = len(group)
        reasons = Counter(_friendly_result(x["result"]) for x in group)
        ips = sorted({x["ip"] for x in group if x["ip"]})
        items.append((group[0]["ts"], n >= 5,
                      f"{n} failed sign-in{'s' if n > 1 else ''} from {place} ("
                      + ", ".join(r.lower() + (f" x{c}" if c > 1 else "") for r, c in reasons.most_common()) + ")"
                      + (f", IP {', '.join(ips[:3])}" if ips else "")))
    for r in f["rule_changes"]:
        items.append((r["ts"], True, r["op"] + (f": {r['item']}" if r["item"] else "")))
    for r in f["forwarding"]:
        items.append((r["ts"], True, r["detail"]))
    for r in f["public_links"]:
        items.append((r["ts"], True, "Public sharing link created" + (f" for {r['item']}" if r["item"] else "")))
    merged = {}
    for r in f["shares"]:
        m = merged.setdefault((r["ts"][:16], r["item"]), {"ts": r["ts"], "ops": []})
        if r["op"] not in m["ops"]:
            m["ops"].append(r["op"])
    for (_minute, item), m in merged.items():
        ops = "; ".join(o[:1].lower() + o[1:] for o in m["ops"])
        items.append((m["ts"], False, f"Shared{(': ' + item) if item else ''} ({ops})"))
    for r in f["admin_changes"]:
        items.append((r["ts"], False, f"Account changed by {r['who']}: {r['what']}"))
    for r in f["alerts"]:
        items.append((r["ts"], True, f"Security alert: {r['title']}"))
    for r in f["log_clearing"]:
        items.append((r["ts"], True, "Windows security log cleared" + (f" on {r['host']}" if r["host"] else "")))
    for r in f["phish"]:
        items.append((r["ts"], False, f"{r['verdict']} email blocked" + (f" ({r['action']})" if r["action"] else "")
                      + (f": “{r['subject']}”" if r["subject"] else "") + (f" from {r['sender']}" if r["sender"] else "")))
    for day, n in f["downloads_by_day"].items():
        if n >= 50:
            items.append((day + "T00:00:00Z", False, f"{n} files downloaded on {_fmt_day(day)}"))
    for day, n in f["deletes_by_day"].items():
        if n >= 100:
            items.append((day + "T00:00:00Z", False, f"{n} emails deleted on {_fmt_day(day)}"))
    items.sort(key=lambda x: x[0] or "")
    return items


# ---------------- rendering ----------------

def _table(headers, rows, cls=""):
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<table class="{cls}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def _chart(f, start, end):
    days = []
    d = start.date()
    while d <= end.date() and len(days) < 120:
        days.append(d.isoformat())
        d = d.fromordinal(d.toordinal() + 1)
    if not days:
        return ""
    peak = max([f["by_day"].get(x, 0) for x in days] + [1])
    w, h, gap = 720, 160, 2
    bw = max(2, (w - gap * len(days)) / len(days))
    bars = []
    for i, day in enumerate(days):
        n = f["by_day"].get(day, 0)
        failed = f["failed_by_day"].get(day, 0)
        bh = 0 if not n else max(2, n / peak * (h - 24))
        x = i * (bw + gap)
        bars.append(f'<rect x="{x:.1f}" y="{h - 18 - bh:.1f}" width="{bw:.1f}" height="{bh:.1f}" class="bar">'
                    f'<title>{_fmt_day(day)}: {n} actions{f", {failed} failed sign-ins" if failed else ""}</title></rect>')
        if failed:
            bars.append(f'<circle cx="{x + bw / 2:.1f}" cy="{h - 22 - bh:.1f}" r="3" class="fail"/>')
    step = max(1, len(days) // 8)
    labels = [f'<text x="{i * (bw + gap):.1f}" y="{h - 4}" class="axis">{_fmt_day(days[i])}</text>' for i in range(0, len(days), step)]
    return (f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="Activity per day">' + "".join(bars) + "".join(labels)
            + "</svg>" f'<p class="small">Actions by the account per day (peak {peak:,}).'
            + (' <span class="dot"></span> marks days with failed sign-ins.</p>' if f["failed_by_day"] else "</p>"))


def _counter_table(counter, headers, limit=15):
    rows = [[esc(k), f"{n:,}"] for k, n in counter.most_common(limit)]
    more = f"<p class='small'>Top {limit} of {len(counter):,}.</p>" if len(counter) > limit else ""
    return _table(headers, rows, "compact") + more


def build_client_report_html(client_name, entity, start, end, events, search_info=None, generated_at=None):
    f = analyze(events, entity, search_info)
    iocs = collect_associated(facts=f)
    overview = activity_overview(f)
    notable = timeline(f)
    generated_at = generated_at or datetime.now(start.tzinfo)
    signins = f["signins"]
    ok_signins = sum(1 for s in signins if s["ok"])
    n_sources = len(f["searched"])

    tiles = [
        (f"{f['own_events']:,}", "Actions by the account"), (f"{len(signins):,}", "Sign-ins"),
        (f"{len(signins) - ok_signins:,}", "Failed sign-ins"),
        (f"{len(iocs['signin_ips'])}", "Sign-in IP addresses"),
        (f"{(len(f['messages_accessed']) or f['ops']['MailItemsAccessed']):,}", "Emails read/synced"),
        (f"{len(f['sent']):,}", "Emails sent"),
        (f"{sum(f['downloads'].values()):,}", "File downloads"),
    ]
    if f["phish"]:
        tiles.append((f"{len(f['phish'])}", "Malicious emails blocked"))
    tiles_html = "".join(f'<div class="tile"><div class="v">{esc(v)}</div><div class="l">{esc(lbl)}</div></div>' for v, lbl in tiles)

    overview_html = _table(["Activity", "In the data", "Details"], [
        [f"<strong>{esc(name)}</strong>", f'<span class="st {st}">{STATUS_LABEL[st][0]}</span> {esc(STATUS_LABEL[st][1])}', esc(detail)]
        for name, st, detail in overview], "overview")

    if notable:
        shown = notable[:TIMELINE_LIMIT]
        tl_rows = [[esc(_fmt_day(ts[:10])) if ts.endswith("T00:00:00Z") else esc(_fmt_time(ts)),
                    f'<span class="st {"found" if hi else "none"}">●</span>' if hi else "", esc(text)]
                   for ts, hi, text in shown]
        timeline_html = _table(["When", "", "Event"], tl_rows, "timeline")
        if len(notable) > TIMELINE_LIMIT:
            timeline_html += f"<p class='small'>First {TIMELINE_LIMIT} of {len(notable)} notable events.</p>"
        timeline_html += "<p class='small'><span class='st found'>●</span> marks sign-in failures, mailbox rule or forwarding changes, public sharing, alerts and log clearing.</p>"
    else:
        timeline_html = "<p class='none'>No notable events in the period.</p>"

    # access
    access_html = "<p class='none'>No cloud sign-ins were recorded for this account in the period.</p>"
    if signins:
        places = defaultdict(lambda: {"n": 0, "failed": 0, "orgs": Counter(), "first": "", "last": ""})
        for s in signins:
            pl = places[_place(s["city"], s["region"], s["country"])]
            pl["n"] += 1
            pl["failed"] += 0 if s["ok"] else 1
            if s["org"]:
                pl["orgs"][s["org"]] += 1
            pl["first"] = min(pl["first"] or s["ts"], s["ts"])
            pl["last"] = max(pl["last"], s["ts"])

        def provider(v):
            orgs = [o for o, _ in v["orgs"].most_common(2)]
            notes = {_cloud_note(o) for o in orgs} - {""}
            return esc(", ".join(orgs) or "-") + "".join(f"<div class='small'>{esc(n)}</div>" for n in notes)
        loc_rows = [[esc(k), provider(v), str(v["n"]), str(v["failed"]), esc(_fmt_time(v["first"])), esc(_fmt_time(v["last"]))]
                    for k, v in sorted(places.items(), key=lambda kv: -kv[1]["n"])]
        devices = Counter(s["device"] for s in signins if s["device"]).most_common(6)
        failures = Counter(_friendly_result(s["result"]) for s in signins if not s["ok"]).most_common(5)
        access_html = (
            f"<p>{len(signins)} sign-ins between {esc(_fmt_time(min(s['ts'] for s in signins)))} and "
            f"{esc(_fmt_time(max(s['ts'] for s in signins)))}: {ok_signins} successful, {len(signins) - ok_signins} failed"
            + (" (" + esc(", ".join(f"{r.lower()}: {n}" for r, n in failures)) + ")" if failures else "") + ".</p>"
            + _table(["Location (estimated)", "Internet provider", "Sign-ins", "Failed", "First seen", "Last seen"], loc_rows)
            + ("<h3>Devices and apps used to sign in</h3><p>" + esc(", ".join(f"{d} ({n})" for d, n in devices)) + "</p>" if devices else "")
        )
    if f["sso_apps"]:
        access_html += ("<h3>Business applications opened through single sign-on</h3><p>"
                        + esc(", ".join(f"{a} ({n})" for a, n in f["sso_apps"].most_common(8))) + "</p>")
    if f["computers"]:
        access_html += ("<h3>Company computers signed in to</h3><p>"
                        + esc(", ".join(f"{h} ({n})" for h, n in f["computers"].most_common(8))) + "</p>")

    # email
    groups = defaultdict(Counter)
    for (workload, op), n in f["workload_ops"].items():
        if op in OPERATIONS:
            group, label = OPERATIONS[op]
        else:
            group = WORKLOAD_GROUPS.get(workload.lower(), "Other apps")
            label = OTHER_LABEL.get(group) or f"{WORKLOAD_NAMES.get(workload.lower(), workload or 'Other')} activity"
        groups[group][label] += n
    email_html = "<p class='none'>No email activity by this account in the period.</p>"
    if groups.get("Email"):
        email_html = _counter_table(groups["Email"], ["Action", "Count"], 12)
        if f["messages_accessed"]:
            email_html += f"<p>{len(f['messages_accessed']):,} distinct messages were opened or synced.</p>"
        if f["rule_changes"] or f["forwarding"]:
            email_html += "<h3>Inbox rule and forwarding changes</h3>" + _table(
                ["When", "Change"], [[esc(_fmt_time(r["ts"])), esc(r["op"] + (f": {r['item']}" if r["item"] else ""))] for r in f["rule_changes"]]
                + [[esc(_fmt_time(r["ts"])), esc(r["detail"])] for r in f["forwarding"]], "compact")
        if f["sent"]:
            subjects = Counter(x["subject"] or "(no subject)" for x in f["sent"])
            email_html += "<h3>Emails sent - most frequent subjects</h3>" + _counter_table(subjects, ["Subject", "Sent"], 15)
    # files
    files_html = "<p class='none'>No file activity by this account in the period.</p>"
    if groups.get("Files"):
        files_html = _counter_table(groups["Files"], ["Action", "Count"], 12)
        if f["downloads"]:
            files_html += "<h3>Files downloaded</h3>" + _counter_table(f["downloads"], ["File", "Downloads"], 20)
        if f["shares"] or f["public_links"]:
            shared = Counter([x["item"] or "(unnamed)" for x in f["shares"]] + [x["item"] or "(unnamed)" for x in f["public_links"]])
            files_html += "<h3>Files shared</h3>" + _counter_table(shared, ["File", "Sharing actions"], 20)
        if f["files_touched"]:
            files_html += "<h3>Most-used files</h3>" + _counter_table(f["files_touched"], ["File", "Actions"], 15)
    other_html = ""
    for group in ("Teams", "Other apps"):
        if groups.get(group):
            other_html += f"<h3>{esc(group)}</h3>" + _counter_table(groups[group], ["Action", "Count"], 10)

    sources = sorted({DATA_SOURCE_LABELS.get(s, s.title()) for s in f["searched"]})
    other_tools = ", ".join(f"{n} ({c})" for n, c in f["other_security_tools"].most_common(5))
    intro = (f"This report summarizes the activity Rapid7 recorded for <strong>{esc(entity)}</strong> across "
             f"{n_sources} monitored data source{'s' if n_sources != 1 else ''} between {esc(engine._human_dt(start))} and "
             f"{esc(engine._human_dt(end))}. It shows what was done with the account in that period - the access and "
             f"actions that were available to anyone using it.")

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Account Activity Summary - {esc(client_name)} - {esc(entity)}</title>
<style>
:root {{ --head:#334155; --head2:#475569; --accent:#2563eb; --fail:#d97706; --text:#1f2933; --muted:#5f6b7a; --line:#e2e6ec; --bg:#f5f7fa;
  --found:#1d4ed8; --found-bg:#e0e9fb; --none:#5f6b7a; --none-bg:#eef0f3; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:'Segoe UI', -apple-system, Arial, sans-serif; color:var(--text); background:var(--bg); line-height:1.5; }}
.page {{ max-width:960px; margin:0 auto; padding:24px 20px 60px; }}
header {{ background:linear-gradient(135deg,var(--head),var(--head2)); color:#fff; border-radius:12px; padding:26px 28px;
  border-bottom:4px solid var(--accent); margin-bottom:20px; }}
header h1 {{ margin:0; font-size:26px; }}
header .who {{ font-size:17px; opacity:.95; margin-top:4px; }}
header .meta {{ font-size:13px; opacity:.85; margin-top:12px; }}
section {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:20px 24px; margin-bottom:16px; }}
h2 {{ margin:0 0 12px; font-size:18px; color:var(--head); border-bottom:2px solid var(--accent); display:inline-block; padding-bottom:3px; }}
h3 {{ font-size:14px; color:var(--head); margin:18px 0 6px; }}
.tiles {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:10px; }}
.tile {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:12px; text-align:center; }}
.tile .v {{ font-size:22px; font-weight:700; color:var(--accent); }}
.tile .l {{ font-size:12px; color:var(--muted); }}
table {{ width:100%; border-collapse:collapse; font-size:13.5px; margin-top:6px; }}
th {{ text-align:left; background:#f1f4f8; color:var(--head); font-weight:600; padding:8px 10px; border-bottom:2px solid var(--line); }}
td {{ padding:7px 10px; border-bottom:1px solid var(--line); vertical-align:top; word-break:break-word; }}
table.compact td, table.compact th {{ padding:5px 8px; }}
table.compact td:last-child {{ text-align:right; white-space:nowrap; width:1%; }}
table.overview td:nth-child(2) {{ white-space:nowrap; width:1%; }}
table.timeline td:first-child {{ white-space:nowrap; color:var(--muted); width:1%; }}
table.timeline td:nth-child(2) {{ width:1%; }}
.st {{ font-size:12px; }} .st.found {{ color:var(--found); }} .st.none, .st.na {{ color:var(--none); }}
.chart {{ width:100%; height:auto; }} .chart .bar {{ fill:var(--head2); }} .chart .fail {{ fill:var(--fail); }}
.chart .axis {{ font-size:10px; fill:var(--muted); }}
.dot {{ display:inline-block; width:8px; height:8px; border-radius:50%; background:var(--accent); }}
ul.sources {{ margin:4px 0 10px; padding-left:20px; font-size:14px; }}
.small, .none {{ font-size:12.5px; color:var(--muted); }} .none {{ font-style:italic; }}
footer {{ text-align:center; font-size:12px; color:var(--muted); margin-top:24px; }}
@media print {{
  body {{ background:#fff; }} .page {{ padding:0; max-width:none; }} section {{ border-color:#d5dbe3; break-inside:auto; }}
  h2, h3 {{ break-after:avoid; }} tr {{ break-inside:avoid; }}
  header, .tile .v, th, .st, .chart {{ -webkit-print-color-adjust:exact; print-color-adjust:exact; }}
}}
</style></head>
<body><div class="page">
<header>
  <h1>Account Activity Summary</h1>
  <div class="who">{esc(client_name)} &middot; {esc(entity)}</div>
  <div class="meta">Period: {esc(engine._human_dt(start))} to {esc(engine._human_dt(end))}<br>
  Generated {esc(generated_at.strftime('%B %d, %Y').replace(' 0', ' '))} from Rapid7 InsightIDR data &middot; Confidential</div>
</header>

<section><h2>Overview</h2><p>{intro}</p><div class="tiles">{tiles_html}</div></section>

<section><h2>Activity found</h2>{overview_html}</section>

<section><h2>Notable events</h2>{timeline_html}</section>

<section><h2>Access to the account</h2>{access_html}</section>

<section><h2>Email</h2>{email_html}</section>

<section><h2>Files</h2>{files_html}</section>

{f'<section><h2>Other applications</h2>{other_html}</section>' if other_html else ''}

<section><h2>Associated entities</h2>{associated_tables_html(iocs)}</section>

<section><h2>Activity over time</h2>{_chart(f, start, end)}</section>

<section><h2>Scope</h2>
  <p>Data sources included in this search:</p>
  <ul class="sources">{"".join(f"<li>{esc(x)}</li>" for x in sources) or "<li>none</li>"}</ul>
  <p>{f["own_events"]:,} actions by the account are summarized.{f" {f['other_people_events']:,} further records only mentioned the account (for example, email other people sent to it) and are not described." if f["other_people_events"] else ""}{f" Other security tools also recorded related events: {esc(other_tools)}." if other_tools else ""}</p>
  <p class="small">Locations are estimated from internet provider information and may show nearby towns rather than an exact
  address. This summary reflects only the data collected by the monitoring platform for the period above.</p>
</section>
<footer>Confidential &middot; {esc(client_name)}</footer>
</div></body></html>"""
