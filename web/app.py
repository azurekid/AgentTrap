import asyncio
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.types import ASGIApp, Message, Receive, Scope, Send

import threat_intel
from scan_agents_md import DEFAULT_ALLOW, SEV
from web import navigation, publications, sources as research
from web.archive import Archive, ArchiveError
from web.atlas import DATA as ATLAS_DATA, annotate
from web.evaluation import evaluate, methodology
from web.artifacts import identify
from web.registry import Registry, RegistryError
from web.statistics import Statistics, StatisticsError
from web.repository import (
    MAX_FILE, MAX_FILES, MAX_TOTAL, ScanInputError, decode_document,
    fetch_repository, is_skill_member, is_target, safe_path,
)

ROOT = Path(__file__).resolve().parent
LOG = logging.getLogger("agentlens")
MAX_BODY = 6 * 1024 * 1024
MAX_FEEDBACK_BODY = 64 * 1024
UPLOAD_SUFFIXES = (".md", ".mdc", ".json", ".toml", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".rb")
POLICY = {
    "archive": "For all scans, including private repositories, files with HIGH or CRITICAL findings are automatically "
               "retained for security investigation. Original content, including any credentials it contains, "
               "is kept in a private archive for 30 days. Do not submit content you are not authorized to share.",
    "archive_consent_default": True,
    "retention_days": 30, "max_files": MAX_FILES, "max_file_bytes": MAX_FILE,
    "max_total_bytes": MAX_TOTAL, "detectors": len(ATLAS_DATA["rules"]),
    "uniqueness_consent_default": True,
    "automatic_retention": True,
    "private_scans_retained": True,
    "fingerprints": "Only snapshots with HIGH or CRITICAL findings are recorded centrally indefinitely. "
                    "New finding digests include only HIGH/CRITICAL findings. Report-local identities still cover all files. "
                    "Qualifying content fingerprints and indexed exact-byte file and inspected-text hashes, including private scans, "
                    "are publicly searchable with sanitized snapshot reports. "
                    "Lookup retrieves stored metadata and redacted excerpts only, never full files or repository contents, and never starts a scan. "
                    "Self-declared frontmatter names and up to 24 redacted finding excerpts are published for qualifying snapshots, including private repositories and uploads. "
                    "Signature verification metadata, including operator publisher labels and signing-certificate fingerprints, is public for qualifying snapshots. "
                    "Detected-secret redaction cannot guarantee confidentiality. Full originals and access tokens are not published. "
                    "Source paths and repository URLs are not separate public fields. Startup removes non-high/critical and unclassifiable legacy "
                    "snapshot records and lookup links, preserving historical finding/evaluation digests and counters. "
                    "Historical unrecorded scans are not backfilled.",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    from web.signatures import publishers
    await run_in_threadpool(publishers)
    app.state.archive = await run_in_threadpool(Archive)
    app.state.archive.prune()
    app.state.statistics = await run_in_threadpool(Statistics, app.state.archive)
    app.state.registry = await run_in_threadpool(Registry, app.state.archive)
    async def cleanup() -> None:
        while True:
            await asyncio.sleep(3600)
            try:
                await run_in_threadpool(app.state.archive.prune)
            except (OSError, ArchiveError):
                LOG.error("Archive retention cleanup failed")
    task = asyncio.create_task(cleanup())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        app.state.archive.close()


app = FastAPI(title="AgentLens", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


def client_key(scope: Scope, hops: int) -> str:
    """Client address for rate limiting.

    Forwarded headers are ignored unless TRUSTED_PROXY_HOPS is set. Each trusted proxy
    appends the address it saw, so the entry `hops` from the right is the first one a
    client cannot forge (Azure App Service front end: 1; plus Azure Front Door: 2).
    """
    client = scope.get("client")
    key = client[0] if client else "unknown"
    if hops <= 0:
        return key
    forwarded = [v.decode("latin-1") for k, v in scope["headers"] if k == b"x-forwarded-for"]
    entries = [part.strip() for part in ",".join(forwarded).split(",") if part.strip()]
    if len(entries) < hops:
        return key
    entry = entries[-hops]
    if entry.startswith("["):
        return entry[1:entry.find("]")] if "]" in entry else entry
    return entry.rsplit(":", 1)[0] if entry.count(":") == 1 else entry


class PublicGuard:
    """Bound bodies before multipart parsing; rate-limit without trusting forwarded IPs by default."""
    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.trusted_hops = int(os.getenv("TRUSTED_PROXY_HOPS", "0"))
        if not 0 <= self.trusted_hops <= 4:
            raise RuntimeError("TRUSTED_PROXY_HOPS must be between 0 and 4.")
        self.visitors: dict[str, deque[float]] = defaultdict(deque)
        self.global_requests: deque[float] = deque()
        self.feedback: dict[str, deque[float]] = defaultdict(deque)
        self.feedback_global: deque[float] = deque()
        self.lookups: dict[str, deque[float]] = defaultdict(deque)
        self.lookups_global: deque[float] = deque()
        self.active = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        is_scan = path.startswith("/api/scan")
        is_feedback = path == "/api/feedback"
        if path.startswith("/api/fingerprints/"):
            now = time.monotonic()
            for key in list(self.lookups):
                if not self.lookups[key] or now - self.lookups[key][-1] > 60:
                    del self.lookups[key]
            key = client_key(scope, self.trusted_hops)
            if key not in self.lookups and len(self.lookups) >= 5000:
                return await JSONResponse({"detail": "Service is busy. Try later."}, 429)(scope, receive, send)
            window = self.lookups[key]
            for queue in (window, self.lookups_global):
                while queue and now - queue[0] > 60:
                    queue.popleft()
            if len(window) >= 60 or len(self.lookups_global) >= 300:
                return await JSONResponse({"detail": "Fingerprint lookup limit reached. Try later."}, 429,
                                          headers={"Retry-After": "60"})(scope, receive, send)
            window.append(now)
            self.lookups_global.append(now)
        headers = dict(scope["headers"])
        limit = MAX_FEEDBACK_BODY if is_feedback else MAX_BODY
        if is_feedback:
            if scope["method"] != "POST":
                return await JSONResponse({"detail": "POST required."}, 405)(scope, receive, send)
            host = headers.get(b"host", b"").decode("latin-1")
            origin = headers.get(b"origin")
            if origin and origin.decode("latin-1") not in (f"https://{host}", f"http://{host}"):
                return await JSONResponse({"detail": "Cross-origin requests are not accepted."}, 403)(scope, receive, send)
            now = time.monotonic()
            for key in list(self.feedback):
                if not self.feedback[key] or now - self.feedback[key][-1] > 600:
                    del self.feedback[key]
            while self.feedback_global and now - self.feedback_global[0] > 3600:
                self.feedback_global.popleft()
            key = client_key(scope, self.trusted_hops)
            if key not in self.feedback and len(self.feedback) >= 5000:
                return await JSONResponse({"detail": "Service is busy. Try later."}, 429)(scope, receive, send)
            window = self.feedback[key]
            while window and now - window[0] > 600:
                window.popleft()
            if len(window) >= 5 or len(self.feedback_global) >= 200:
                return await JSONResponse({"detail": "Feedback limit reached. Try again later."}, 429,
                                          headers={"Retry-After": "600"})(scope, receive, send)
            window.append(now)
            self.feedback_global.append(now)
        if is_scan:
            if scope["method"] != "POST":
                return await JSONResponse({"detail": "POST required."}, 405)(scope, receive, send)
            host = headers.get(b"host", b"").decode("latin-1")
            origin = headers.get(b"origin")
            if origin and origin.decode("latin-1") not in (f"https://{host}", f"http://{host}"):
                return await JSONResponse({"detail": "Cross-origin scan requests are not accepted."}, 403)(scope, receive, send)
            now = time.monotonic()
            for key in list(self.visitors):
                if not self.visitors[key] or now - self.visitors[key][-1] > 600:
                    del self.visitors[key]
            key = client_key(scope, self.trusted_hops)
            if key not in self.visitors and len(self.visitors) >= 5000:
                return await JSONResponse({"detail": "Service is busy. Try later."}, 429)(scope, receive, send)
            window = self.visitors[key]
            for queue in (window, self.global_requests):
                while queue and now - queue[0] > 600:
                    queue.popleft()
            if len(window) >= 10 or len(self.global_requests) >= 60 or self.active >= 2:
                return await JSONResponse({"detail": "Scan limit reached. Try again later."}, 429,
                                          headers={"Retry-After": "600"})(scope, receive, send)
            window.append(now)
            self.global_requests.append(now)
            self.active += 1
        async def secured_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                style_src = b"style-src 'self'"
                script_src = b"script-src 'self'"
                if snapshot := publications.SNAPSHOTS.get(path):
                    style_src += b" " + snapshot[1]
                    script_src = b"script-src 'none'"
                message["headers"] += [
                    (b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"), (b"cache-control", b"no-store"),
                    (b"content-security-policy", b"default-src 'self'; " + script_src + b"; " + style_src + b"; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                ]
            await send(message)
        try:
            if is_scan or is_feedback:
                body = bytearray()
                deadline = time.monotonic() + 15
                while True:
                    message = await asyncio.wait_for(receive(), timeout=max(0.001, deadline - time.monotonic()))
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > limit:
                        return await JSONResponse({"detail": "Request is too large."}, 413)(scope, receive, secured_send)
                    body.extend(chunk)
                    if not message.get("more_body"):
                        break
                delivered = False
                async def bounded_receive() -> Message:
                    nonlocal delivered
                    if not delivered:
                        delivered = True
                        return {"type": "http.request", "body": bytes(body), "more_body": False}
                    return await receive()
                await self.app(scope, bounded_receive, secured_send)
            else:
                await self.app(scope, receive, secured_send)
        except TimeoutError:
            await JSONResponse({"detail": "Request body timed out."}, 408)(scope, receive, secured_send)
        finally:
            if is_scan:
                self.active -= 1


app.add_middleware(PublicGuard)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # FastAPI's default errors include input values, which may contain secrets.
    return JSONResponse({"detail": "Invalid scan request. Check the URL, token and workflow option."}, 422)


@app.get("/", response_class=HTMLResponse)
def index():
    return navigation.render_static_page("index.html")


@app.api_route("/newsletter", methods=["GET", "HEAD"], response_class=HTMLResponse)
def newsletter_page():
    editions = publications.newsletter_editions()
    target = editions[0].path if editions else "/newsletter/archive"
    return RedirectResponse(target, status_code=307, headers={"Cache-Control": "no-store"})


@app.get("/newsletter/archive", response_class=HTMLResponse)
def newsletter_archive():
    return publications.render_page(archive=True)


@app.api_route("/newsletter/{issue}", methods=["GET", "HEAD"], response_class=HTMLResponse)
def newsletter_edition(issue: str):
    path = f"/newsletter/{issue}"
    snapshot = publications.SNAPSHOTS.get(path)
    edition = next((item for item in publications.CATALOG.editions if item.path == path), None)
    if snapshot is None or edition is None:
        raise HTTPException(404, "Newsletter edition not found")
    return navigation.render_edition(
        snapshot[0], publications.edition_sidebar(path),
        title=edition.title,
        description=edition.summary,
        url=f"{publications.SITE}{edition.path}",
        image_url=f"{publications.SITE}/assets/newsletter-banner.jpg",
    )


@app.get("/news", response_class=HTMLResponse)
def latest_news(request: Request):
    return publications.render_page(archive=False, storage_service=request.app.state.archive.service)


@app.get(publications.FEED_PATH)
def news_feed(request: Request):
    return Response(
        publications.render_rss(storage_service=request.app.state.archive.service),
        media_type="application/rss+xml",
    )


@app.get("/scan")
def scan_page(mode: str | None = None):
    # The scanner lives on the landing page; keep /scan links working.
    return RedirectResponse("/?mode=repo#scanner" if mode == "repo" else "/#scanner", status_code=308)


@app.get("/coverage", response_class=HTMLResponse)
def coverage_page():
    return navigation.render_static_page("coverage.html", "/coverage")


class FeedbackFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule: str = Field(max_length=64, pattern=r"^[A-Z0-9-]+$")
    severity: str = Field(pattern=r"^(CRITICAL|HIGH|MEDIUM|LOW)$")
    path: str = Field(max_length=300)
    line: int = Field(ge=0, le=10_000_000)
    json_pointer: str | None = Field(default=None, max_length=8192, pattern=r"^/")
    snippet: str | None = Field(default=None, max_length=300)


class FeedbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    source: str = Field(default="", max_length=300)
    commit: str | None = Field(default=None, max_length=64)
    comment: str = Field(default="", max_length=1000)
    findings: list[FeedbackFinding] = Field(min_length=1, max_length=50)


@app.post("/api/feedback", status_code=201)
async def submit_feedback(payload: FeedbackRequest, request: Request):
    record = payload.model_dump()
    record["created_at"] = datetime.now(timezone.utc).isoformat()
    record["kind"] = "false_positive"
    try:
        await run_in_threadpool(request.app.state.archive.store_feedback, record)
    except ArchiveError:
        LOG.error("Feedback write failed; scan_id=%s", payload.scan_id)
        return JSONResponse({"detail": "Feedback could not be saved. Try again later."}, 503)
    return {"status": "received"}


@app.get("/report", response_class=HTMLResponse)
def report_page():
    return navigation.render_static_page("report.html", "/#scanner")


@app.get("/fingerprints", response_class=HTMLResponse)
def fingerprint_page():
    return navigation.render_static_page("fingerprints.html", "/fingerprints")


@app.get("/api/fingerprints/{digest}")
def fingerprint_lookup(digest: str, request: Request):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        raise HTTPException(422, "Enter a full 64-character SHA256 snapshot fingerprint or inspected-text hash.")
    try:
        result = request.app.state.registry.lookup(digest.lower())
    except RegistryError as exc:
        LOG.error("Fingerprint lookup failed")
        raise HTTPException(503, "Fingerprint lookup is temporarily unavailable.") from exc
    if result is None:
        raise HTTPException(404, "No snapshot or indexed inspected-text hash matches. Older text hashes need a rescan. This does not mean it is safe.")
    return result


@app.get("/samples", response_class=HTMLResponse)
def samples_page():
    return navigation.render_static_page("samples.html", "/samples")


@app.api_route("/assets/{name}", methods=["GET", "HEAD"])
def asset(name: str):
    if name not in ("app.js", "fx.js", "research.js", "sarif.js", "radar.js", "checks.js", "fingerprints.js",
                    "style.css", "site-nav.css", "newsletter-banner.jpg"):
        raise HTTPException(404)
    return FileResponse(ROOT / "static" / name)


@app.get("/api/policy")
def policy():
    return POLICY


@app.get("/api/methodology")
def evaluation_methodology():
    return methodology()


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.get("/sources", response_class=HTMLResponse)
def sources():
    return navigation.render_static_page("sources.html", "/sources")


@app.get("/api/sources")
def sources_data():
    return research.load()


@app.get("/api/samples")
def samples_data():
    return FileResponse(ROOT / "samples.json", media_type="application/json")


SCAN_TIMEOUT = min(max(int(os.environ.get("SCAN_TIMEOUT_SECONDS", "45")), 5), 80)


def scan_documents(documents: list[dict[str, str]]) -> list[dict]:
    try:
        result = subprocess.run(
            [sys.executable, "-m", "web.scan_worker"], input=json.dumps(documents),
            capture_output=True, text=True, timeout=SCAN_TIMEOUT, cwd=ROOT.parent, check=True,
        )
        output = json.loads(result.stdout)
    except subprocess.TimeoutExpired as exc:
        raise ScanInputError(f"Scanner exceeded its {SCAN_TIMEOUT}-second time limit. Scan fewer files.") from exc
    except (subprocess.CalledProcessError, ValueError) as exc:
        raise RuntimeError("Scanner process failed.") from exc
    if "error" in output:
        raise ScanInputError(output["error"])
    return output["files"]


def apply_threat_intel(files: list[dict], documents: list[dict[str, str]], enabled: bool) -> dict:
    """Look up URLs from the inspected files with abuse.ch URLhaus and add any listings as findings.

    Runs here, not in the isolated scan worker, which never makes network calls. Lookup failures
    never fail the scan: they are reported in the returned summary and the coverage checks.
    """
    if not enabled:
        return threat_intel.summary("disabled", "URL reputation lookup was turned off for this scan.")
    client = threat_intel.client_from_env()
    if client is None:
        return threat_intel.summary("not_configured", "No URLhaus Auth-Key is configured on this server.")
    inspected = {file["path"] for file in files}
    targets = [doc for doc in documents if doc["path"] in inspected
               and PurePosixPath(doc["path"]).name != "skill.oms.sig"]
    hits, summary = threat_intel.inspect(targets, DEFAULT_ALLOW, client, threat_intel.excluded_hosts())
    for file in files:
        if new := hits.get(file["path"]):
            # The worker masks every snippet of a file with a detected secret; keep that policy.
            threat_intel.merge(file["findings"], new,
                               redact_all=any(f["rule"].startswith("SECRET-") for f in file["findings"]),
                               redaction="[REDACTED: file contains potential credential]")
    return summary


def make_report(documents: list[dict[str, str]], source: str, skipped: list[str], commit: str | None,
                archive: Archive, scan_options: dict | None = None) -> dict:
    files = scan_documents(documents)
    intel = apply_threat_intel(files, documents, (scan_options or {}).get("threat_intel", True))
    skipped = [*skipped, *[
        f"{file['path']} (structured MCP inspection incomplete)"
        for file in files if file.get("mcp", {}).get("status") == "incomplete"
    ]]
    skipped.extend(
        f"{file['path']} (encoded-text inspection incomplete)"
        for file in files if file.get("decoding", {}).get("status") == "incomplete"
    )
    atlas = annotate(files)
    counts = Counter(f["severity"] for file in files for f in file["findings"])
    worst = max((SEV[s] for s in counts), default=0)
    verdict = "REVIEW REQUIRED" if worst >= SEV["HIGH"] else "NO HIGH-RISK SIGNALS DETECTED"
    if skipped:
        verdict = "INCOMPLETE SCAN - REVIEW REQUIRED"
    elif not files:
        verdict = "NO TARGET FILES"
    status = "partial" if skipped else ("complete" if files else "no_targets")
    evaluation, provenance = evaluate(files, documents, status, intel)
    artifacts = identify(files, documents, provenance["detector_sha256"], bool(skipped), scan_options or {})
    for artifact in artifacts:
        skill_path = "SKILL.md" if artifact["root"] == "." else artifact["root"] + "/SKILL.md"
        signature = next((file["signature"] for file in files if file.get("signature")
                          and (file["path"] == skill_path or file["path"].lower() == skill_path.lower())), None)
        if signature:
            artifact["signature"] = signature
    report = {
        "id": uuid4().hex, "created_at": datetime.now(timezone.utc).isoformat(),
        "source": source, "commit": commit, "files": files, "skipped": skipped,
        "status": status, "evaluation": evaluation, "provenance": provenance,
        "artifacts": artifacts, "scan_options": scan_options or {},
        "inventory": {
            "skill_snapshots": sum(a["kind"] == "skill_snapshot" for a in artifacts),
            "complete_skill_packages": sum(a["package_complete"] for a in artifacts),
            "mcp_snapshots": sum(a["kind"] == "mcp_snapshot" for a in artifacts),
            "agent_files": sum(a["kind"] == "agent_file" for a in artifacts),
        },
        "summary": {"files": len(files), "findings": sum(counts.values()),
                    "severities": {s: counts[s] for s in reversed(SEV)},
                    "verdict": verdict},
        "atlas": atlas,
        "threat_intel": intel,
        "disclaimer": "Static heuristics, not a safety certification. False positives and missed threats are possible. "
                      "Secret values are not validated with providers. Revoke and rotate real exposed credentials.",
    }
    try:
        count = archive.store(documents, report)
        report["archive"] = {"status": "stored" if count else "not_required", "files": count, "retention_days": 30}
    except ArchiveError:
        LOG.error("Investigation archive write failed; scan_id=%s", report["id"])
        report["archive"] = {"status": "failed", "files": 0, "retention_days": 30,
                             "message": "Scan completed, but investigation archiving failed. Contact the operator."}
    return report


async def execute(documents: list[dict[str, str]], source: str, skipped: list[str], commit: str | None,
                  request: Request, scan_options: dict | None = None):
    try:
        report = await run_in_threadpool(make_report, documents, source, skipped, commit,
                                         request.app.state.archive, scan_options)
    except ScanInputError as exc:
        raise HTTPException(422, str(exc)) from exc
    except RuntimeError as exc:
        LOG.error("Scanner process failed")
        raise HTTPException(500, "Scanner failed. No complete result is available.") from exc
    try:
        await run_in_threadpool(
            request.app.state.statistics.add, report["summary"]["files"], report["summary"]["findings"],
        )
        report["statistics"] = {"status": "recorded"}
    except StatisticsError:
        LOG.error("Statistics update failed; scan_id=%s", report["id"])
        report["statistics"] = {
            "status": "failed", "message": "Scan completed, but site-wide activity totals could not be updated.",
        }
    try:
        known = await run_in_threadpool(request.app.state.registry.add, report)
        for artifact in report["artifacts"]:
            artifact["seen_before"] = known[artifact["content_id"]]
            artifact["registry_status"] = "not_eligible" if artifact["seen_before"] is None else "recorded"
        report["uniqueness"] = {"status": "recorded"}
    except RegistryError:
        LOG.error("Uniqueness update failed; scan_id=%s", report["id"])
        for artifact in report["artifacts"]:
            artifact["seen_before"] = None
        report["uniqueness"] = {
            "status": "failed",
            "message": "Scan completed, but fingerprint tracking failed or reached capacity. Prior sightings are unknown. Some records may have been stored; resubmission is safe.",
        }
    return report


@app.get("/api/statistics")
def statistics(request: Request):
    try:
        return request.app.state.statistics.read()
    except StatisticsError as exc:
        LOG.error("Statistics read failed")
        raise HTTPException(503, "Activity totals are temporarily unavailable.") from exc


@app.get("/api/statistics/unique")
def unique_statistics(request: Request):
    try:
        return request.app.state.registry.read()
    except RegistryError as exc:
        LOG.error("Uniqueness counters unavailable")
        raise HTTPException(503, "Uniqueness counters are temporarily unavailable.") from exc


@app.post("/api/scan/files")
async def scan_uploads(request: Request):
    try:
        async with request.form(max_files=MAX_FILES, max_fields=5, max_part_size=MAX_FILE) as form:
            workflows_value = form.get("include_workflows", "false")
            if workflows_value not in ("true", "false"):
                raise ScanInputError("Invalid workflow option.")
            workflows = workflows_value == "true"
            discover_value = form.get("discover", "false")
            if discover_value not in ("true", "false"):
                raise ScanInputError("Invalid discovery option.")
            discover = discover_value == "true"
            consent_value = form.get("archive_consent", "true")
            if consent_value not in ("true", "false"):
                raise ScanInputError("Invalid archive consent option.")
            unique_value = form.get("uniqueness_consent", "true")
            if unique_value not in ("true", "false"):
                raise ScanInputError("Invalid uniqueness consent option.")
            intel_value = form.get("threat_intel", "true")
            if intel_value not in ("true", "false"):
                raise ScanInputError("Invalid URL reputation option.")
            documents, seen = [], set()
            roots = {str(PurePosixPath(safe_path(upload.filename or "")).parent)
                     for key, upload in form.multi_items() if key == "files" and isinstance(upload, UploadFile)
                     and PurePosixPath(upload.filename or "").name.lower() == "skill.md"}
            total = 0
            for key, upload in form.multi_items():
                if key in ("include_workflows", "discover", "archive_consent", "uniqueness_consent", "threat_intel"):
                    continue
                if key != "files" or not isinstance(upload, UploadFile):
                    raise ScanInputError("Use the files field for uploads.")
                path = safe_path(upload.filename or "")
                if path in seen:
                    raise ScanInputError("Duplicate file paths are not accepted.")
                seen.add(path)
                if discover and not (is_target(path, workflows) or is_skill_member(path, roots, workflows)):
                    continue
                suffix = Path(path).suffix.lower()
                if not (is_target(path, workflows) or is_skill_member(path, roots, workflows) or suffix in UPLOAD_SUFFIXES):
                    raise ScanInputError("Upload Markdown, JSON, TOML, skill scripts, or supported agent rule/config files.")
                content = await upload.read(MAX_FILE + 1)
                total += len(content)
                if total > MAX_TOTAL or len(documents) >= MAX_FILES:
                    raise ScanInputError("Upload limit exceeded (500 files, 5 MiB total).")
                document = decode_document(path, content)
                document.update(raw_sha256=hashlib.sha256(content).hexdigest(), raw_bytes=str(len(content)))
                documents.append(document)
            inspected = {doc["path"] for doc in documents}
            for doc in documents:
                if PurePosixPath(doc["path"]).name.lower() == "skill.md":
                    root = str(PurePosixPath(doc["path"]).parent)
                    doc["signature_scope_complete"] = str(not any(
                        path not in inspected and (root == "." or path.startswith(root + "/")) for path in seen
                    )).lower()
            if not documents and not discover:
                raise ScanInputError("Select at least one file to inspect.")
    except ScanInputError as exc:
        raise HTTPException(422, str(exc)) from exc
    return await execute(documents, "File upload", [], None, request,
                         scan_options={"include_workflows": workflows, "threat_intel": intel_value == "true"})


class RepositoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=240)
    include_workflows: bool = False
    archive_consent: bool = True
    uniqueness_consent: bool = True
    threat_intel: bool = True
    token: str | None = Field(default=None, max_length=256, repr=False)


@app.post("/api/scan/repository")
async def scan_repository(payload: RepositoryRequest, request: Request):
    token = (payload.token or "").strip() or None
    try:
        documents, skipped, sha = await run_in_threadpool(
            fetch_repository, payload.url, payload.include_workflows, token)
    except ScanInputError as exc:
        raise HTTPException(422, str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, "The repository host is unavailable or timed out. Upload selected files or try later.") from exc
    return await execute(documents, payload.url.strip(), skipped, sha, request,
                         scan_options={"include_workflows": payload.include_workflows,
                                       "threat_intel": payload.threat_intel})
