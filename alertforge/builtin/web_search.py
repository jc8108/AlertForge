"""Search the web - right-click any value (IP, hash, domain, process name,
selected text...) and open a search for it in the browser. Also "Look up IP
location" for IP addresses.

The engine and the IP lookup site are settings (Settings > Web Search):
Google, Bing, DuckDuckGo, Brave, or any search URL with {value} in it.
Nothing is sent anywhere except as a link the browser opens.
"""

import ipaddress
import urllib.parse

from alertforge.api import EntityType, Plugin, Setting

ENGINES = {
    "Google": "https://www.google.com/search?q={value}",
    "Bing": "https://www.bing.com/search?q={value}",
    "DuckDuckGo": "https://duckduckgo.com/?q={value}",
    "Brave": "https://search.brave.com/search?q={value}",
}
CUSTOM = "Custom"
DEFAULT_IP_LOOKUP = "https://www.iplocation.net/ip-lookup?query={value}"


def ip_lookup_url(ip: str, pattern: str = "") -> str:
    """Browser URL for the IP location site ("" if the pattern has no {value})."""
    pattern = (pattern or "").strip() or DEFAULT_IP_LOOKUP
    if "{value}" not in pattern:
        return ""
    return pattern.replace("{value}", urllib.parse.quote(ip.strip(), safe=":"))


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.strip()).is_global
    except ValueError:
        return False


def search_url(value: str, engine: str = "Google", custom_url: str = "") -> str:
    """Browser URL that searches `engine` for `value` ("" if a custom engine
    has no usable URL). The value is URL-encoded once."""
    pattern = custom_url.strip() if engine == CUSTOM else ENGINES.get(engine, ENGINES["Google"])
    if "{value}" not in pattern:
        return ""
    return pattern.replace("{value}", urllib.parse.quote_plus(value.strip()))


class WebSearch(Plugin):
    id = "web_search"
    name = "Web Search"
    description = "Right-click any value > Search on Google (or the search engine you choose); IP > Look up IP location."
    settings = [
        Setting("engine", "Search engine", default="Google", kind="choice", choices=list(ENGINES) + [CUSTOM],
                help="Used by right-click > Search on .... Whatever you search is sent to that site, "
                     "so don't search for client names or other sensitive values."),
        Setting("custom_url", "Custom search URL", default="",
                help="Only for Custom: the engine's search address with {value} where the search term "
                     "goes, e.g. https://www.startpage.com/do/search?q={value}"),
        Setting("ip_lookup_url", "IP location lookup", default=DEFAULT_IP_LOOKUP,
                help="Used by right-click an IP > Look up IP location. {value} is replaced with the IP, "
                     "e.g. https://ipinfo.io/{value}"),
    ]

    def register(self, ctx):
        self.ctx = ctx
        ctx.add_action(self.label, self.search)   # any value, including plain text
        ctx.add_action("Look up IP location", self.ip_location, accepts=[EntityType.IP])

    def engine(self):
        return self.ctx.get_setting("engine", "Google") or "Google"

    def label(self):
        engine = self.engine()
        return "Search the web" if engine == CUSTOM else f"Search on {engine}"

    def search(self, entity):
        url = search_url(entity.value, self.engine(), self.ctx.get_setting("custom_url", ""))
        if not url:
            self.ctx.show_info("Web Search Not Set Up",
                               "Add a custom search URL containing {value} in Settings > Web Search, "
                               "or pick one of the listed search engines.")
            return
        self.ctx.open_url(url)

    def ip_location(self, entity):
        if not is_public_ip(entity.value):
            self.ctx.show_info("Private Address",
                               f"{entity.value} is a private, internal or reserved address, so it has no "
                               "public location to look up.")
            return
        url = ip_lookup_url(entity.value, self.ctx.get_setting("ip_lookup_url", DEFAULT_IP_LOOKUP))
        if not url:
            self.ctx.show_info("IP Lookup Not Set Up",
                               "The IP location lookup address in Settings > Web Search needs {value} "
                               "where the IP goes.")
            return
        self.ctx.open_url(url)
