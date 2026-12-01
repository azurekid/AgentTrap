"""Optional URL reputation lookups against abuse.ch URLhaus (https://urlhaus-api.abuse.ch/).

Enabled only when an Auth-Key is configured (environment variable URLHAUS_AUTH_KEY). The
static scanners stay offline: callers run these lookups after scanning, outside the isolated
web scan worker. Lookups are bounded in count and time and cached in memory.

What is sent to abuse.ch:
- the exact URL (without its #fragment) for public http(s) URLs found in scanned files;
- the host name, for hosts that are not on allowlist.json (shared platforms such as github.com
  host listed URLs, so only exact URLs are checked there).
What is never sent: URLs with embedded credentials or credential-like query parameters (their
host may still be checked), private, loopback and reserved addresses, reserved documentation
domains (example.com, *.test, *.invalid, ...), single-label and internal names, and hosts the
operator excludes. File contents and paths are never sent.

Standard library only, so the command-line scanner can use it without extra dependencies.
"""
import ipaddress
import json
import os
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from scan_agents_md import SECRET_RULES, URL, finding, host_allowed

PROVIDER = "abuse.ch URLhaus"
API = "https://urlhaus-api.abuse.ch/v1/"
REFERENCE_PREFIX = "https://urlhaus.abuse.ch/"
ENV_KEY = "URLHAUS_AUTH_KEY"
ENV_EXCLUDE = "URLHAUS_EXCLUDE_HOSTS"
SOURCE_REF = "73"  # SOURCES.md entry for the URLhaus API.

MAX_URLS = 100        # unique URLs looked up per scan
MAX_HOSTS = 50        # unique hosts looked up per scan
REQUEST_TIMEOUT = 6   # seconds per HTTP request
DEADLINE = 20         # seconds for all lookups of one scan
WORKERS = 8
MAX_RESPONSE = 2 * 1024 * 1024
CACHE_TTL = 3600
CACHE_SIZE = 10_000

URL_STATUS = ("online", "offline", "unknown")
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
RESERVED_SUFFIXES = ("example", "test", "invalid", "localhost", "local", "internal", "intranet",
                     "lan", "home", "corp", "private", "home.arpa", "onion")
HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
# Query-parameter names that may carry credentials or signed access (OAuth, SAS, presigned URLs).
SENSITIVE_PARAM = re.compile(r"token|key|secret|sig|pass|pwd|auth|session|code|cred|jwt|otp|ticket|"
                             r"^x-amz-|^x-goog-|^(sv|se|sp|sr|st|skoid)$", re.I)
TRAILING = ".,;:!?'\"*_~\\"


class LookupFailed(Exception):
    """A lookup could not be completed (network, HTTP, quota or response format)."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError for the 3xx response


def _is_reserved(host):
    return (any(host == d or host.endswith("." + d) for d in RESERVED_DOMAINS)
            or any(host == s or host.endswith("." + s) for s in RESERVED_SUFFIXES))


def candidate(raw, allow, exclude=()):
    """Decide what may be looked up for one URL found in text.

    Returns None when nothing may be sent, else {"url": str | None, "host": str, "host_lookup": bool}.
    """
    raw = raw.rstrip(TRAILING)
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").rstrip(".").lower()
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host:
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global:
            return None
    elif not HOSTNAME.match(host) or _is_reserved(host):
        return None
    if host_allowed(host, exclude):
        return None
    sendable = (
        not parts.username and not parts.password and len(raw) <= 2048
        and not any(rx.search(raw) for _, _, _, rx in SECRET_RULES)
        and not any(SENSITIVE_PARAM.search(name) for name, _ in parse_qsl(parts.query, keep_blank_values=True))
    )
    url = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, "")) if sendable else None
    # URLhaus host lookups accept host names and IPv4 addresses.
    host_lookup = not host_allowed(host, allow) and (address is None or address.version == 4)
    return {"url": url, "host": host, "host_lookup": host_lookup}


def _text(value, limit=64):
    return value[:limit] if isinstance(value, str) else None


def _blacklists(value):
    if not isinstance(value, dict):
        return {}
    return {key: _text(value.get(key), 40) for key in ("spamhaus_dbl", "surbl") if _text(value.get(key), 40)}


def _reference(value):
    return value if isinstance(value, str) and value.startswith(REFERENCE_PREFIX) and len(value) < 200 else None


def _tags(value):
    return [tag[:40] for tag in value if isinstance(tag, str)][:10] if isinstance(value, list) else []


def blocklisted(blacklists):
    """Blocklist verdicts reported alongside URLhaus data, as readable labels."""
    out = []
    dbl = blacklists.get("spamhaus_dbl")
    if dbl and dbl != "not listed":
        out.append(f"Spamhaus DBL: {dbl}")
    if blacklists.get("surbl") == "listed":
        out.append("SURBL: listed")
    return out


def parse_url(data):
    """Normalise a /v1/url/ response: a listing dict, or None when URLhaus has no entry."""
    status = data.get("query_status")
    if status in ("no_results", "invalid_url"):
        return None
    if status != "ok":
        raise LookupFailed(f"URLhaus query status: {_text(status, 40) or 'missing'}")
    url_status = data.get("url_status")
    return {
        "url_status": url_status if url_status in URL_STATUS else "unknown",
        "threat": _text(data.get("threat"), 40),
        "tags": _tags(data.get("tags")),
        "date_added": _text(data.get("date_added"), 40),
        "blacklists": _blacklists(data.get("blacklists")),
        "reference": _reference(data.get("urlhaus_reference")),
    }


def parse_host(data):
    """Normalise a /v1/host/ response: a listing dict, or None when URLhaus has no entry."""
    status = data.get("query_status", data.get("query_staus"))  # the API docs' sample has this typo
    if status in ("no_results", "invalid_host"):
        return None
    if status != "ok":
        raise LookupFailed(f"URLhaus query status: {_text(status, 40) or 'missing'}")
    urls = data.get("urls") if isinstance(data.get("urls"), list) else []
    try:
        count = int(data.get("url_count") or len(urls))
    except (TypeError, ValueError):
        count = len(urls)
    return {
        "url_count": count,
        # URLhaus returns at most 100 URLs per host, so this is a lower bound for busy hosts.
        "urls_online": sum(isinstance(u, dict) and u.get("url_status") == "online" for u in urls),
        "firstseen": _text(data.get("firstseen"), 40),
        "blacklists": _blacklists(data.get("blacklists")),
        "reference": _reference(data.get("urlhaus_reference")),
    }


class URLhaus:
    """Small URLhaus API client with a shared TTL cache. `transport(endpoint, field, value) -> dict`
    can replace HTTP in tests."""

    def __init__(self, auth_key, transport=None, ttl=CACHE_TTL, size=CACHE_SIZE):
        if not auth_key:
            raise ValueError("A URLhaus Auth-Key is required.")
        self._key = auth_key
        self._transport = transport or self._http
        self._opener = build_opener(ProxyHandler({}), _NoRedirect)
        self._cache = OrderedDict()
        self._lock = threading.Lock()
        self._ttl, self._size = ttl, size

    def __repr__(self):
        return "URLhaus(auth_key=<redacted>)"

    def _http(self, endpoint, field, value):
        request = Request(API + endpoint + "/", data=urlencode({field: value}).encode(), method="POST",
                          headers={"Auth-Key": self._key, "User-Agent": "AgentLens-scanner",
                                   "Accept": "application/json"})
        try:
            with self._opener.open(request, timeout=REQUEST_TIMEOUT) as response:
                body = response.read(MAX_RESPONSE + 1)
        except HTTPError as exc:
            reason = "Auth-Key rejected" if exc.code in (401, 403) else f"HTTP {exc.code}"
            raise LookupFailed(f"URLhaus {reason}") from None
        except (URLError, OSError) as exc:
            raise LookupFailed("URLhaus unreachable or timed out") from exc
        if len(body) > MAX_RESPONSE:
            raise LookupFailed("URLhaus response too large")
        try:
            data = json.loads(body)
        except ValueError as exc:
            raise LookupFailed("URLhaus returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise LookupFailed("URLhaus returned an unexpected response")
        return data

    def _cached(self, endpoint, field, value, parse):
        key = (endpoint, value)
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(key)
            if entry and entry[0] > now:
                self._cache.move_to_end(key)
                return entry[1], True
        result = parse(self._transport(endpoint, field, value))
        with self._lock:
            self._cache[key] = (now + self._ttl, result)
            self._cache.move_to_end(key)
            while len(self._cache) > self._size:
                self._cache.popitem(last=False)
        return result, False

    def url(self, url):
        return self._cached("url", "url", url, parse_url)

    def host(self, host):
        return self._cached("host", "host", host, parse_host)


_CLIENTS = {}
_CLIENTS_LOCK = threading.Lock()


def client_from_env(environ=os.environ):
    """Shared client for the configured key (one cache per process), or None when not configured."""
    key = environ.get(ENV_KEY, "").strip()
    if not key:
        return None
    with _CLIENTS_LOCK:
        if key not in _CLIENTS:
            _CLIENTS.clear()
            _CLIENTS[key] = URLhaus(key)
        return _CLIENTS[key]


def excluded_hosts(environ=os.environ):
    """Operator-excluded host names: URLHAUS_EXCLUDE_HOSTS plus self-managed SCM servers."""
    hosts = []
    for name in (ENV_EXCLUDE, "SCM_GITLAB_HOSTS", "SCM_AZDO_HOSTS"):
        hosts += [h.strip().lower().rstrip(".") for h in environ.get(name, "").split(",") if h.strip()]
    return hosts


def url_finding(line, raw, listing):
    status = listing["url_status"]
    details = [status] + ([f"tags: {', '.join(listing['tags'])}"] if listing["tags"] else [])
    message = (f"URLhaus lists this URL as a malware distribution URL ({'; '.join(details)})"
               if status == "online" else
               f"URLhaus lists this URL as a past malware distribution URL ({'; '.join(details)})")
    hit = finding(line, "CRITICAL" if status == "online" else "HIGH", "URLHAUS-URL", message, raw, SOURCE_REF)
    hit["evidence_source"] = "threat_intel"
    hit["threat_intel"] = {"provider": PROVIDER, "type": "url", **listing}
    return hit


def host_finding(line, raw, host, listing):
    blocks = blocklisted(listing["blacklists"])
    count, online = listing["url_count"], listing["urls_online"]
    if not count and not blocks:
        return None
    parts = []
    if count:
        parts.append(f"{count} malware distribution URL(s) recorded"
                     + (f", {online} online" if online else ", none online"))
    parts += blocks
    hit = finding(line, "HIGH" if online or blocks else "MEDIUM", "URLHAUS-HOST",
                  f"URLhaus has history for host {host}: {'; '.join(parts)}", raw, SOURCE_REF)
    hit["evidence_source"] = "threat_intel"
    hit["threat_intel"] = {"provider": PROVIDER, "type": "host", "host": host, **listing}
    return hit


def summary(status, detail, **counts):
    return {"provider": PROVIDER, "status": status, "detail": detail, "reference": REFERENCE_PREFIX,
            "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **{key: counts.get(key, 0) for key in ("urls_found", "urls_queried", "hosts_queried",
                                                   "not_sent", "matches", "cached", "errors")},
            "limits_reached": bool(counts.get("limits_reached"))}


def inspect(documents, allow, client, exclude=(), max_urls=MAX_URLS, max_hosts=MAX_HOSTS, deadline=DEADLINE):
    """Look up URLs found in `documents` ([{"path", "text"}]).

    Returns ({path: [finding, ...]}, summary). Lookup failures never raise; they make the
    summary "incomplete" or "unavailable" and are reported in it.
    """
    occurrences, urls, hosts, not_sent = [], {}, {}, set()
    for document in documents:
        for line_no, line in enumerate(re.split(r"\r?\n", document["text"]), 1):
            for raw in URL.findall(line):
                raw = raw.rstrip(TRAILING)
                found = candidate(raw, allow, exclude)
                if found is None:
                    not_sent.add(raw)
                    continue
                if found["url"]:
                    urls.setdefault(found["url"], None)
                else:
                    not_sent.add(raw)
                if found["host_lookup"]:
                    hosts.setdefault(found["host"], None)
                occurrences.append((document["path"], line_no, raw, found))
    total = len({raw for _, _, raw, _ in occurrences} | not_sent)
    if not urls and not hosts:
        detail = ("No public URLs eligible for lookup were found." if total else "No URLs were found.")
        return {}, summary("not_applicable", detail, urls_found=total, not_sent=len(not_sent))
    limited = len(urls) > max_urls or len(hosts) > max_hosts
    url_list, host_list = list(urls)[:max_urls], list(hosts)[:max_hosts]
    results, errors, cached = {}, [], 0
    pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="urlhaus")
    try:
        futures = {pool.submit(client.url, u): ("url", u) for u in url_list}
        futures.update({pool.submit(client.host, h): ("host", h) for h in host_list})
        done, pending = wait(futures, timeout=deadline)
        for future in done:
            try:
                results[futures[future]], from_cache = future.result()
                cached += from_cache
            except LookupFailed as exc:
                errors.append(str(exc))
            except Exception:  # noqa: BLE001 - one bad lookup must not fail the scan
                errors.append("URLhaus lookup failed")
        if pending:
            errors += ["URLhaus lookups exceeded the time limit"] * len(pending)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    by_path = {}
    for path, line_no, raw, found in occurrences:
        hits = by_path.setdefault(path, [])
        listing = results.get(("url", found["url"])) if found["url"] else None
        if listing:
            hits.append(url_finding(line_no, raw, listing))
        host_listing = results.get(("host", found["host"])) if found["host_lookup"] else None
        if host_listing and not listing:
            hit = host_finding(line_no, raw, found["host"], host_listing)
            if hit:
                hits.append(hit)
    seen, findings = set(), {}
    for path, hits in by_path.items():
        for hit in hits:
            key = (path, hit["line"], hit["rule"], hit["snippet"])
            if key not in seen:
                seen.add(key)
                findings.setdefault(path, []).append(hit)
    matches = sum(len(v) for v in findings.values())
    queried = len(url_list) + len(host_list)
    if errors and len(errors) >= queried:
        status, detail = "unavailable", f"All {queried} lookups failed: {sorted(set(errors))[0]}."
    elif errors or limited:
        status = "incomplete"
        notes = []
        if errors:
            notes.append(f"{len(errors)} of {queried} lookups failed ({'; '.join(sorted(set(errors)))})")
        if limited:
            notes.append(f"only the first {max_urls} URLs and {max_hosts} hosts were checked")
        detail = "Checked against URLhaus, but " + " and ".join(notes) + "."
    else:
        status = "performed"
        detail = (f"Checked {len(url_list)} URL(s) and {len(host_list)} host(s) against URLhaus; "
                  f"{matches} listing(s) found.")
    if not_sent:
        detail += f" {len(not_sent)} URL(s) were not sent (private, reserved, excluded or credential-bearing)."
    return findings, summary(status, detail, urls_found=total, urls_queried=len(url_list),
                             hosts_queried=len(host_list), not_sent=len(not_sent), matches=matches,
                             cached=cached, errors=len(errors), limits_reached=limited)


def merge(existing, new, redact_all=False, redaction="[REDACTED: potential credential]"):
    """Add threat-intel findings to a file's findings, keeping the file's secret-redaction policy."""
    secret_lines = {f["line"] for f in existing if f["rule"].startswith("SECRET-")}
    whole = redact_all or any(f["rule"] == "SECRET-PRIVATE-KEY" for f in existing)
    for hit in new:
        if whole or hit["line"] in secret_lines:
            hit["snippet"] = redaction
    existing.extend(new)
    return existing
