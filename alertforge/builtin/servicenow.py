"""Search in ServiceNow - right-click any value and open a ServiceNow
search for it in the browser.

Uses the analyst's existing browser session (SSO), so there are no API
credentials and nothing is sent anywhere except as a link the browser opens.
Configure the instance in Settings > ServiceNow.
"""

import urllib.parse

from alertforge.api import Plugin, Setting

TABLE_CHOICES = ["sn_si_incident", "task", "incident"]
UI_CHOICES = ["Next Experience", "Classic"]
DEFAULT_INSTANCE = ""   # set per analyst in Settings > ServiceNow


def normalize_instance(value: str) -> str:
    """'acme', 'acme.service-now.com' or 'https://acme.service-now.com/'
    -> 'https://acme.service-now.com'. '' if blank."""
    v = (value or "").strip().rstrip("/")
    if not v:
        return ""
    if "://" not in v:
        v = "https://" + v
    parts = urllib.parse.urlsplit(v)
    host = parts.netloc
    if "." not in host:
        host += ".service-now.com"
    return f"{parts.scheme}://{host}"


def search_url(instance: str, table: str, value: str, custom: str = "",
               ui: str = "Next Experience", view: str = "") -> str:
    """Browser URL that searches ServiceNow for `value`.

    Default: the table's list view filtered by keyword search
    (123TEXTQUERY321 is ServiceNow's keyword-search field in list
    filters), optionally in a named list view (sysparm_view). With the
    Next Experience UI that classic list link is wrapped in
    /now/nav/ui/classic/params/target/<encoded link> - which is why the
    search term ends up encoded twice, matching what ServiceNow itself
    produces. A custom pattern overrides all of it; {instance} and {value}
    are filled in (value URL-encoded once).
    """
    base = normalize_instance(instance)
    # "^" separates conditions in a ServiceNow filter, so it can't appear
    # inside the search term.
    term = value.strip().replace("^", " ")
    if custom.strip():
        return (custom.strip()
                .replace("{instance}", base.split("://", 1)[-1])
                .replace("{value}", urllib.parse.quote(term, safe="")))
    table = (table or "task").strip() or "task"
    query = urllib.parse.quote(f"123TEXTQUERY321={term}", safe="")
    classic = f"{urllib.parse.quote(table)}_list.do?sysparm_query={query}&sysparm_first_row=1"
    if view.strip():
        classic += f"&sysparm_view={urllib.parse.quote(view.strip(), safe='')}"
    if (ui or "").lower().startswith("classic"):
        return f"{base}/{classic}"
    return f"{base}/now/nav/ui/classic/params/target/{urllib.parse.quote(classic, safe='')}"


class ServiceNowSearch(Plugin):
    id = "servicenow"
    name = "ServiceNow"
    description = "Right-click any value > Search in ServiceNow (opens your browser; no API access needed)."
    settings = [
        Setting("instance", "Instance", default=DEFAULT_INSTANCE,
                help="Your ServiceNow address, e.g. yourcompany.service-now.com"),
        Setting("table", "Search in", default="sn_si_incident", kind="choice", choices=TABLE_CHOICES,
                help="sn_si_incident = Security Incidents; task = all ticket types; incident = Incidents."),
        Setting("ui", "Open in", default="Next Experience", kind="choice", choices=UI_CHOICES,
                help="Next Experience = ServiceNow's current interface (links start with /now/nav/ui). "
                     "Classic = the older interface."),
        Setting("view", "List view (optional)", default="",
                help="Name of the list view to open the results in (sysparm_view in a ServiceNow list "
                     "link), e.g. my_list_view. Blank = ServiceNow's default view."),
        Setting("custom_url", "Custom search URL (optional)", default="",
                help="Only if the default search doesn't suit your instance. Use {instance} and {value}, e.g. "
                     "https://{instance}/textsearch.do?sysparm_search={value}"),
    ]

    def register(self, ctx):
        self.ctx = ctx
        ctx.add_action("Search in ServiceNow", self.search)   # any value, incl. ticket numbers

    def search(self, entity):
        instance = self.ctx.get_setting("instance", DEFAULT_INSTANCE)
        custom = self.ctx.get_setting("custom_url", "")
        if not instance and not custom:
            self.ctx.show_info("ServiceNow Not Set Up",
                               "Add your ServiceNow instance in Settings > ServiceNow first "
                               "(e.g. yourcompany.service-now.com).")
            return
        self.ctx.open_url(search_url(
            instance, self.ctx.get_setting("table", "sn_si_incident"), entity.value, custom,
            ui=self.ctx.get_setting("ui", "Next Experience"), view=self.ctx.get_setting("view", "")))
