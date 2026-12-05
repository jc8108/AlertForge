"""Rapid7 InsightIDR client: Investigations API + Log Search API. Both confirmed
working end-to-end against a real client Organization API key (2026-08-11).

Each customer in this MSSP has their own dedicated Organization API key
(single-org scoped), so this is a class you instantiate per customer rather
than module-level functions. See customers.json for the customer -> key
mapping.

Region matters for the log-search host (rest.logs.insight.rapid7.com is
region-pinned; hitting the wrong region returns a misleading auth error, not
a 404) but did not matter for the investigations gateway in our testing.
Rapid7's managed-organizations API returns "us1" for what is publicly
documented as the "us" region -- there is no "us1.api.insight.rapid7.com"
host. REGION_HOST_MAP normalizes that.
"""

import random
import threading
import time
import requests

# How many times to retry a request Rapid7 rejects with 429 (Too Many
# Requests) or a transient 5xx before giving up. Matters now that log-search
# batches run in parallel - several at once are more likely to hit the rate
# limit than one at a time were.
MAX_RETRIES = 5
RETRYABLE_STATUS = {429, 502, 503, 504}

REGION_HOST_MAP = {
    "us1": "us",
    "us": "us",
    "us2": "us2",
    "us3": "us3",
    "eu": "eu",
    "ca": "ca",
    "au": "au",
    "ap": "ap",
}


def detect_region(api_key: str, candidate_regions: list[str] | None = None) -> str | None:
    """Probe the log-management endpoint across regions to find which one a key belongs to.

    The log-search host is region-pinned and returns a misleading auth error
    (400015) rather than a clean 404 when hit with the wrong region, so this
    is a real network probe, not a guess from a client-side table.
    """
    regions = candidate_regions or ["us", "us2", "us3", "eu", "ca", "au", "ap"]
    for region in regions:
        url = f"https://{region}.rest.logs.insight.rapid7.com/management/logs"
        try:
            resp = requests.get(url, headers={"X-Api-Key": api_key}, timeout=15)
        except requests.RequestException:
            continue
        if resp.status_code == 200:
            return region
    return None


class Rapid7Client:
    def __init__(self, api_key: str, region: str = "us3"):
        self.api_key = api_key
        self.region = REGION_HOST_MAP.get(region.lower(), region.lower())
        # One requests.Session per thread: run_correlation queries several
        # log batches in parallel, and a Session isn't guaranteed to be
        # thread-safe. See the `session` property below.
        self._local = threading.local()

        self.investigations_url = f"https://{self.region}.api.insight.rapid7.com/idr/v2/investigations/"
        self.log_mgmt_url = f"https://{self.region}.rest.logs.insight.rapid7.com/management/logs"
        self.logs_query_url = f"https://{self.region}.rest.logs.insight.rapid7.com/query/logs/"

    @property
    def session(self) -> requests.Session:
        sess = getattr(self._local, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.headers.update({"X-Api-Key": self.api_key})
            self._local.session = sess
        return sess

    def _request(self, method: str, url: str, **kwargs) -> requests.Response:
        """session.request() with retry/backoff on rate limiting (429) and
        transient gateway errors. Honors Retry-After when Rapid7 sends it,
        otherwise waits 2, 4, 8, 16... seconds (plus a little jitter so
        parallel batches don't all retry at the same instant)."""
        for attempt in range(MAX_RETRIES + 1):
            resp = self.session.request(method, url, **kwargs)
            if resp.status_code not in RETRYABLE_STATUS or attempt == MAX_RETRIES:
                return resp
            retry_after = resp.headers.get("Retry-After", "")
            delay = float(retry_after) if retry_after.isdigit() else 2 ** (attempt + 1)
            time.sleep(delay + random.uniform(0, 1))
        return resp

    # ---- Investigations (confirmed working) ----

    def list_investigations(
        self,
        start_time: str,
        end_time: str,
        statuses: list[str] | None = None,
        priorities: list[str] | None = None,
    ) -> list[dict]:
        headers = {**self.session.headers, "Accept-version": "investigations-preview"}
        params = {"index": 0, "size": 100, "start_time": start_time, "end_time": end_time}
        if statuses:
            params["statuses"] = ",".join(statuses)
        if priorities:
            params["priorities"] = ", ".join(priorities)

        investigations: list[dict] = []
        resp = self.session.get(self.investigations_url, headers=headers, params=params, timeout=30)
        resp.raise_for_status()
        result = resp.json()
        total = result.get("metadata", {}).get("total_data", 0)
        investigations.extend(result.get("data", []))
        while len(investigations) < total:
            params["index"] += 1
            resp = self.session.get(self.investigations_url, headers=headers, params=params, timeout=30)
            resp.raise_for_status()
            result = resp.json()
            investigations.extend(result.get("data", []))
        return investigations

    # ---- Log Search (endpoint shape confirmed from working reference code;
    #      access against our own key/permissions NOT yet confirmed) ----

    def get_log_info(self) -> list[dict]:
        """Metadata for every log source visible to this key, including which logset(s) each belongs to."""
        resp = self._request("GET", self.log_mgmt_url, timeout=30)
        resp.raise_for_status()
        return resp.json().get("logs", [])

    def list_logset_names(self) -> list[str]:
        """Distinct logset names (as shown in the InsightIDR console), derived from get_log_info()."""
        logs = self.get_log_info()
        names = {log["logsets_info"][0]["name"] for log in logs if log.get("logsets_info")}
        return sorted(names)

    def list_log_ids_by_logset_name(self, logset_name: str) -> list[str]:
        logs = self.get_log_info()
        return [
            log["id"]
            for log in logs
            if log.get("logsets_info") and log["logsets_info"][0]["name"].upper() == logset_name.upper()
        ]

    def query_events(
        self,
        log_ids: list[str],
        query: str,
        start_time_ms: int,
        end_time_ms: int,
        suppress_msgs: bool = True,
    ) -> list[dict]:
        """Run a LEQL query against the given log IDs over an explicit time window (epoch ms).

        `query` is a raw LEQL statement, e.g. a bare quoted string like '"192.0.2.10"'
        for a broad text search, or a field-aware statement like 'where(source_ip="192.0.2.10")'.
        """
        if not log_ids:
            return []

        body = {
            "logs": log_ids,
            "leql": {
                "during": {"from": start_time_ms, "to": end_time_ms},
                "statement": query,
            },
        }
        url = f"{self.logs_query_url}?per_page=500"

        events: list[dict] = []
        resp = self._request("POST", url, json=body, timeout=60)
        cntr = 0
        while True:
            if resp.status_code == 202:
                # Async query — poll the continuation URL until it's ready
                continue_url = resp.json()["links"][0]["href"]
                while True:
                    resp = self._request("GET", continue_url, timeout=60)
                    if resp.status_code != 202:
                        break
                    time.sleep(1)
                continue
            elif resp.status_code == 200:
                result = resp.json()
                events.extend(result.get("events", []))
                if "links" in result:
                    continue_url = result["links"][0]["href"]
                    resp = self._request("GET", continue_url, timeout=60)
                else:
                    break
            else:
                resp.raise_for_status()
                break
            cntr += 1
            if not suppress_msgs and cntr % 30 == 0:
                print(f"-Gathered {len(events)} events so far...")

        return events
