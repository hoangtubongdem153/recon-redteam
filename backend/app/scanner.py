"""Bounded, scope-aware adapters for public Internet reconnaissance."""
import hashlib
import ipaddress
import json
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .config import ARTIFACT_DIR, MAX_TOOL_SECONDS
from .db import SessionLocal
from .models import Finding, Observation, Project, Scan, utcnow
from .scope import Scope, normalize_domain, safe_url
from .nuclei_presets import select_templates


class ScanCancelled(Exception):
    pass


def digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def artifact_dir(scan_id: str) -> Path:
    path = ARTIFACT_DIR / scan_id
    path.mkdir(parents=True, exist_ok=True)
    return path


def add_observation(scan_id: str, kind: str, asset: str, source: str, data=None, discovered_from=None) -> bool:
    fingerprint = digest(kind, asset)
    artifact = {
        "subfinder": "subfinder.jsonl", "urlfinder": "urlfinder.jsonl",
        "dnsx": "dnsx.jsonl", "httpx": "httpx.jsonl",
        "katana": "katana.jsonl", "historical_probe": "historical_probe.jsonl",
        "naabu": "naabu.jsonl", "nmap": "nmap.xml",
        "dirsearch": "dirsearch-report.json", "nuclei": "nuclei.jsonl",
        "wayback": "wayback.json",
    }.get(source, "urlfinder.jsonl" if kind == "historical_url" else None)
    with SessionLocal() as db:
        db.add(Observation(
            scan_id=scan_id, kind=kind, asset=asset, fingerprint=fingerprint,
            source=source, evidence_ref=artifact, data=data or {}, discovered_from=discovered_from,
        ))
        try:
            db.commit()
            return True
        except IntegrityError:
            db.rollback()
            return False


def add_finding(scan_id: str, asset: str, title: str, severity: str, confidence: str,
                source: str, description: str, evidence=None, fingerprint_key: str = "") -> bool:
    with SessionLocal() as db:
        db.add(Finding(
            scan_id=scan_id, fingerprint=digest(asset, title, source, fingerprint_key), asset=asset,
            title=title, severity=severity, confidence=confidence,
            source=source, description=description, evidence=evidence or {},
        ))
        try:
            db.commit()
            return True
        except IntegrityError:
            db.rollback()
            return False


def set_stage(scan_id: str, name: str, status: str, detail: str = "", count: int = 0) -> None:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan:
            scan.stage = name
            coverage = dict(scan.coverage or {})
            coverage[name] = {"status": status, "detail": detail[:500], "count": count}
            scan.coverage = coverage
            db.commit()


def check_cancel(scan_id: str) -> None:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan and scan.cancel_requested:
            raise ScanCancelled()


def run_tool(scan_id: str, name: str, argv: list[str], timeout: int = MAX_TOOL_SECONDS) -> Path | None:
    output = artifact_dir(scan_id) / f"{name}.jsonl"
    error = artifact_dir(scan_id) / f"{name}.stderr.txt"
    if shutil.which(argv[0]) is None:
        set_stage(scan_id, name, "skipped", f"Tool unavailable: {argv[0]}")
        return None
    set_stage(scan_id, name, "running")
    start = time.monotonic()
    with output.open("wb") as stdout, error.open("wb") as stderr:
        process = subprocess.Popen(argv, stdout=stdout, stderr=stderr, shell=False)
        try:
            while process.poll() is None:
                check_cancel(scan_id)
                if time.monotonic() - start > timeout:
                    raise TimeoutError(f"{name} exceeded {timeout}s")
                if output.stat().st_size > 50_000_000:
                    raise TimeoutError(f"{name} exceeded 50 MB artifact limit")
                time.sleep(0.5)
        except (ScanCancelled, TimeoutError) as exc:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if isinstance(exc, TimeoutError):
                record_command(scan_id, name, argv, -1, time.monotonic() - start)
                set_stage(scan_id, name, "failed", str(exc))
                return None
            raise
    if process.returncode:
        detail = error.read_text(encoding="utf-8", errors="replace")[-500:]
        if not detail.strip():
            detail = output.read_text(encoding="utf-8", errors="replace")[-500:]
        set_stage(scan_id, name, "failed", detail or f"Exit code {process.returncode}")
        record_command(scan_id, name, argv, process.returncode, time.monotonic() - start)
        return None
    record_command(scan_id, name, argv, 0, time.monotonic() - start)
    return output


def record_command(scan_id: str, name: str, argv: list[str], code: int, seconds: float) -> None:
    with (artifact_dir(scan_id) / "commands.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"tool": name, "argv": argv, "exit_code": code,
                                 "duration_seconds": round(seconds, 2), "completed_at": utcnow().isoformat()}) + "\n")


def read_jsonl(path: Path | None):
    if path is None or not path.exists():
        return
    with path.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                yield item


def usable_tool_path(scan_id: str, name: str, result: Path | None) -> tuple[Path | None, str]:
    """Keep complete JSONL records produced before a bounded tool stopped."""
    if result is not None:
        return result, ""
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        stage = (scan.coverage or {}).get(name, {}) if scan else {}
    if stage.get("status") != "failed":
        return None, ""
    artifact = artifact_dir(scan_id) / f"{name}.jsonl"
    if artifact.is_file() and artifact.stat().st_size:
        return artifact, str(stage.get("detail") or "Tool stopped early")
    return None, ""


def response_status(value) -> int | None:
    try:
        status = int(value)
    except (TypeError, ValueError):
        return None
    return status if 100 <= status <= 599 else None


def ingest_katana(scan_id: str, path: Path, scope: Scope, max_urls: int) -> dict[str, int]:
    """Bound memory and keep one classified observation per discovered URL."""
    urls: dict[str, tuple[int | None, str | None]] = {}
    stats = {"rows": 0, "out_of_scope": 0, "over_limit": 0, "confirmed": 0, "discovered": 0}
    for row in read_jsonl(path):
        stats["rows"] += 1
        request = row.get("request") if isinstance(row.get("request"), dict) else {}
        raw = request.get("endpoint") or row.get("url") or ""
        if not isinstance(raw, str) or not scope.url_allowed(raw):
            stats["out_of_scope"] += 1
            continue
        url = safe_url(raw)
        if url not in urls and len(urls) >= max_urls:
            stats["over_limit"] += 1
            continue
        response = row.get("response") if isinstance(row.get("response"), dict) else {}
        status = response_status(response.get("status_code"))
        old_status, old_source = urls.get(url, (None, None))
        if old_status is None or status is not None:
            source = row.get("source")
            urls[url] = (status, str(source)[:500] if source else old_source)
    for url, (status, source) in urls.items():
        kind = "http.endpoint" if status is not None else "http.discovered_url"
        stats["confirmed" if status is not None else "discovered"] += int(
            add_observation(scan_id, kind, url, "katana", {"status_code": status} if status is not None else {}, source))
    return stats


def ingest_historical_probe(scan_id: str, path: Path, scope: Scope) -> int:
    count = 0
    for row in read_jsonl(path):
        url = row.get("url")
        status = response_status(row.get("status_code"))
        if isinstance(url, str) and status is not None and scope.url_allowed(url):
            count += int(add_observation(scan_id, "http.endpoint", safe_url(url), "historical_probe",
                                         {"status_code": status, "location": row.get("location"), "historical": True}))
    return count


def write_lines(scan_id: str, name: str, values: list[str]) -> Path:
    path = artifact_dir(scan_id) / name
    path.write_text("".join(f"{value}\n" for value in values), encoding="utf-8")
    return path


def nuclei_result(scan_id: str, row: dict, scope: Scope, artifact: str) -> bool:
    raw_asset = str(row.get("matched-at") or row.get("host") or "")
    host = urlsplit(raw_asset).hostname if "://" in raw_asset else raw_asset.split(":")[0]
    if not host or not scope.host_allowed(host):
        return False
    if "://" in raw_asset and not scope.url_allowed(raw_asset):
        return False
    asset = safe_url(raw_asset) if "://" in raw_asset and scope.url_allowed(raw_asset) else host
    info = row.get("info") or {}
    template_id = str(row.get("template-id") or "unknown")
    title = str(info.get("name") or template_id)[:240]
    severity = str(info.get("severity") or "info").lower()
    if severity not in {"info", "low", "medium", "high", "critical"}:
        severity = "info"
    matcher = str(row.get("matcher-name") or "")[:120]
    extracted = row.get("extracted-results") or []
    summary = f"Matcher: {matcher}" if matcher else "Template matched"
    if isinstance(extracted, list) and extracted:
        summary += f"; {len(extracted)} extracted item(s) in raw artifact"
    evidence = {"template_id": template_id, "matcher_name": matcher,
                "evidence_summary": summary[:300], "artifact": artifact,
                "tags": info.get("tags"), "type": row.get("type")}
    return add_finding(scan_id, asset, title, severity, "needs_review", "nuclei",
                "Nuclei template match; verify before reporting.", evidence,
                fingerprint_key=f"{template_id}:{matcher}")


def katana_scope_regex(pattern: str) -> str:
    if pattern.startswith("*."):
        domain = re.escape(pattern[2:])
        return rf"^https?://(?:[a-zA-Z0-9-]+\.)+{domain}(?::[0-9]+)?(?:/|$)"
    domain = re.escape(pattern)
    return rf"^https?://{domain}(?::[0-9]+)?(?:/|$)"


def cdx_urls(scan_id: str, root: str, limit: int):
    """Collect archived URLs and timestamps as a separate passive source."""
    import urllib.parse

    params = urllib.parse.urlencode({
        "url": f"*.{root}/*", "output": "json", "fl": "timestamp,original,statuscode",
        "collapse": "urlkey", "limit": str(limit),
    })
    request = Request("https://web.archive.org/cdx/search/cdx?" + params,
                      headers={"User-Agent": "ReconWorkbench/0.1"})
    for attempt in range(3):
        try:
            with urlopen(request, timeout=30) as response:
                rows = json.load(response)
            break
        except HTTPError as exc:
            if exc.code != 429 or attempt == 2:
                set_stage(scan_id, "wayback", "failed", f"Wayback CDX: HTTP {exc.code}; thử lại ở lần quét sau")
                return None
            retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
            delay = min(int(retry_after), 30) if retry_after.isdigit() else 5 * (attempt + 1)
            set_stage(scan_id, "wayback", "running", f"CDX giới hạn tốc độ (429); thử lại sau {delay}s")
            time.sleep(delay)
            check_cancel(scan_id)
        except Exception as exc:
            set_stage(scan_id, "wayback", "failed", f"Wayback CDX: {exc}")
            return None
    (artifact_dir(scan_id) / "wayback.json").write_text(json.dumps(rows), encoding="utf-8")
    return [dict(zip(rows[0], row)) for row in rows[1:]] if rows else []


def write_manifest(scan_id: str) -> None:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if not scan:
            return
        rows = db.scalars(select(Observation).where(Observation.scan_id == scan_id)).all()
        counts = dict(Counter(row.kind for row in rows))
        folder = artifact_dir(scan_id)
        artifacts = []
        for path in folder.iterdir():
            if not path.is_file() or path.name == "manifest.json":
                continue
            digest_value = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest_value.update(block)
            artifacts.append({"name": path.name, "bytes": path.stat().st_size,
                              "sha256": digest_value.hexdigest()})
        versions = {}
        for tool in ("subfinder", "urlfinder", "dnsx", "httpx", "katana", "naabu", "nmap", "dirsearch", "nuclei"):
            if not shutil.which(tool):
                continue
            try:
                result = subprocess.run([tool, "--version" if tool in ("dirsearch", "nmap") else "-version"],
                                        capture_output=True, text=True, timeout=5, check=False)
                versions[tool] = (result.stdout or result.stderr).strip()[:300]
            except Exception:
                versions[tool] = "unavailable"
        manifest = {"schema_version": "1.0", "scan_id": scan_id, "project_id": scan.project_id,
                    "profile": scan.profile, "state": scan.state, "created_at": scan.created_at.isoformat(),
                    "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
                    "scope_snapshot": scan.project_snapshot, "coverage": scan.coverage,
                    "counts": counts, "tool_versions": versions, "artifacts": artifacts}
        (folder / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")


def parse_dirsearch(path: Path):
    """Handle both host-keyed and list-style dirsearch JSON reports."""
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeError):
        return

    def walk(value, base=""):
        if isinstance(value, list):
            for entry in value:
                yield from walk(entry, base)
        elif isinstance(value, dict):
            location = value.get("url") or value.get("path")
            status = value.get("status") or value.get("status_code")
            if location and status:
                url = location if str(location).startswith("http") else base.rstrip("/") + "/" + str(location).lstrip("/")
                yield {"url": url, "status": status, "length": value.get("content-length") or value.get("length")}
            else:
                for key, child in value.items():
                    yield from walk(child, key if str(key).startswith("http") else base)

    yield from walk(data)


def parse_nmap(path: Path):
    if not path.exists():
        return
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return
    for host in root.findall("host"):
        address = next((item.get("addr") for item in host.findall("address") if item.get("addrtype") in ("ipv4", "ipv6")), None)
        if not address:
            continue
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            yield {"ip": address, "port": int(port.get("portid")),
                   "protocol": port.get("protocol"),
                   "name": service.get("name") if service is not None else None,
                   "product": service.get("product") if service is not None else None,
                   "version": service.get("version") if service is not None else None,
                   "method": service.get("method") if service is not None else None}


def run_scan(scan_id: str) -> None:
    from .schemas import Policy

    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if not scan or scan.state != "queued":
            return
        project = db.get(Project, scan.project_id)
        scan.state = "running"
        scan.started_at = utcnow()
        db.commit()

    try:
        if not project or not project.active:
            raise ValueError("Project inactive or missing")
        check_cancel(scan_id)
        target = SimpleNamespace(**(scan.project_snapshot or {
            "root_domain": project.root_domain, "allow_domains": project.allow_domains,
            "deny_domains": project.deny_domains, "allow_ips": project.allow_ips,
            "policy": project.policy,
        }))
        scope = Scope(target)
        policy = Policy.model_validate(target.policy)
        root = normalize_domain(target.root_domain)
        if not scope.host_allowed(root):
            raise ValueError("Root domain is outside the allowlist")
        hosts = {root}
        add_observation(scan_id, "domain", root, "project")

        subfinder_config = Path("/app/config/subfinder-provider.yaml")
        subfinder_args = ["subfinder", "-d", root, "-json", "-silent", "-max-time", "5"]
        if subfinder_config.is_file():
            subfinder_args += ["-pc", str(subfinder_config)]
        path = run_tool(scan_id, "subfinder", subfinder_args)
        for row in read_jsonl(path):
            host = str(row.get("host", "")).lower().rstrip(".")
            if scope.host_allowed(host) and len(hosts) < policy.max_hosts:
                hosts.add(host)
                add_observation(scan_id, "domain", host, "subfinder", {"source": row.get("source")})
        if path:
            set_stage(scan_id, "subfinder", "completed", count=len(hosts))
        check_cancel(scan_id)

        url_candidates: dict[str, dict] = {}
        urlfinder_config = Path("/app/config/urlfinder-provider.yaml")
        urlfinder_args = ["urlfinder", "-d", root, "-j", "-cs", "-rl", str(policy.http_rate_per_second)]
        if urlfinder_config.is_file():
            urlfinder_args += ["-pc", str(urlfinder_config)]
        path = run_tool(scan_id, "urlfinder", urlfinder_args)
        wayback_provider_count = 0
        for row in read_jsonl(path):
            raw = str(row.get("url", ""))
            if scope.url_allowed(raw) and len(url_candidates) < policy.max_urls:
                sources = row.get("sources") if isinstance(row.get("sources"), list) else []
                if any("wayback" in str(source).lower() for source in sources):
                    wayback_provider_count += 1
                url_candidates.setdefault(safe_url(raw), {"source": "urlfinder", "providers": sources})
        if path:
            set_stage(scan_id, "urlfinder", "completed", count=len(url_candidates))
        cdx_rows = cdx_urls(scan_id, root, policy.max_urls)
        cdx_count = 0
        for row in cdx_rows or []:
            raw = str(row.get("original", ""))
            if scope.url_allowed(raw) and len(url_candidates) < policy.max_urls:
                cdx_count += 1
                data = url_candidates.setdefault(safe_url(raw), {"source": "wayback"})
                data["archive_timestamp"] = row.get("timestamp")
                data["archive_status"] = row.get("statuscode")
        if cdx_rows is not None:
            set_stage(scan_id, "wayback", "completed", count=cdx_count + wayback_provider_count)
        elif wayback_provider_count:
            set_stage(scan_id, "wayback", "partial", "CDX không khả dụng; có URL Wayback từ URLFinder", wayback_provider_count)
        for url, data in url_candidates.items():
            add_observation(scan_id, "historical_url", url, str(data["source"]), data)
            host = urlsplit(url).hostname or ""
            if scope.host_allowed(host) and host not in hosts and len(hosts) < policy.max_hosts:
                hosts.add(host)
                add_observation(scan_id, "domain", host, "urlfinder" if data["source"] != "wayback" else "wayback", {"source": data["source"]})
        check_cancel(scan_id)

        host_file = write_lines(scan_id, "hosts.txt", sorted(hosts))
        path = run_tool(scan_id, "dnsx", ["dnsx", "-l", str(host_file), "-a", "-aaaa", "-cname", "-j", "-rl", str(policy.http_rate_per_second)])
        resolved: set[str] = set()
        approved_ips: set[str] = set()
        for row in read_jsonl(path):
            host = str(row.get("host", "")).lower().rstrip(".")
            if not scope.host_allowed(host):
                continue
            addresses = [str(x) for field in ("a", "aaaa") for x in (row.get(field) if isinstance(row.get(field), list) else [row.get(field)] if row.get(field) else [])]
            public = []
            for address in addresses:
                try:
                    if ipaddress.ip_address(address).is_global:
                        public.append(address)
                        if scope.ip_allowed(address):
                            approved_ips.add(address)
                except ValueError:
                    pass
            if public:
                resolved.add(host)
            add_observation(scan_id, "dns.record", host, "dnsx", {"addresses": public, "cname": row.get("cname") or []})
        if path:
            set_stage(scan_id, "dnsx", "completed", count=len(resolved))
        check_cancel(scan_id)

        if scan.profile == "passive":
            for stage in ("httpx", "katana", "historical_probe", "naabu", "nmap", "dirsearch", "nuclei"):
                set_stage(scan_id, stage, "skipped", "Passive profile")
            with SessionLocal() as db:
                current = db.get(Scan, scan_id)
                current.state = "completed"
                current.stage = "completed"
                current.finished_at = utcnow()
                db.commit()
            return

        web_hosts = sorted(resolved)[:policy.max_hosts]
        http_file = write_lines(scan_id, "http_hosts.txt", web_hosts)
        path = run_tool(scan_id, "httpx", ["httpx", "-l", str(http_file), "-j", "-sc", "-title", "-td", "-server", "-ip", "-cdn", "-location", "-tls-grab", "-e", "private-ips", "-rl", str(policy.http_rate_per_second), "-t", "5"]) if web_hosts else None
        origins: set[str] = set()
        for row in read_jsonl(path):
            url = str(row.get("url", ""))
            if not scope.url_allowed(url):
                continue
            parsed = urlsplit(url)
            origin = f"{parsed.scheme}://{parsed.netloc}"
            if len(origins) < policy.max_web_origins:
                origins.add(origin)
            compact = {key: row.get(key) for key in ("status_code", "title", "tech", "webserver", "ip", "cdn", "location", "tls") if key in row}
            add_observation(scan_id, "http.origin", origin, "httpx", compact)
            if parsed.scheme == "http" and row.get("status_code") not in (301, 302, 307, 308):
                add_finding(scan_id, origin, "Unencrypted HTTP origin", "low", "needs_review", "httpx", "The HTTP origin responded without an observed HTTPS redirect. Confirm whether sensitive traffic can use cleartext HTTP.", {"status_code": row.get("status_code")})
        if path:
            set_stage(scan_id, "httpx", "completed", count=len(origins))
        elif not web_hosts:
            set_stage(scan_id, "httpx", "skipped", "No hosts resolved to public IPs")
        check_cancel(scan_id)

        if origins:
            origin_file = write_lines(scan_id, "web_origins.txt", sorted(origins))
            allow_scope = write_lines(scan_id, "katana_allow.regex", [katana_scope_regex(p) for p in scope.allow])
            deny_scope = write_lines(scan_id, "katana_deny.regex", [katana_scope_regex(p) for p in scope.deny] + [re.escape(p) for p in scope.excluded_paths])
            pages = max(1, min(policy.katana_max_pages_per_domain, policy.max_urls // len(origins)))
            result = run_tool(scan_id, "katana", ["katana", "-list", str(origin_file), "-j", "-d", "3", "-jc", "-kf", "all",
                "-or", "-ob", "-mrs", str(policy.katana_max_response_kb * 1024), "-mdp", str(pages),
                "-ct", f"{policy.katana_crawl_minutes}m", "-cs", str(allow_scope), "-cos", str(deny_scope),
                "-e", "private-ips", "-dr", "-rl", str(policy.http_rate_per_second), "-c", "2"],
                timeout=policy.katana_crawl_minutes * 60 + 60)
            path, stop_reason = usable_tool_path(scan_id, "katana", result)
            if path:
                stats = ingest_katana(scan_id, path, scope, policy.max_urls)
                crawl_count = stats["confirmed"] + stats["discovered"]
                detail = f"{stats['confirmed']} có HTTP response; {stats['discovered']} chỉ phát hiện URL"
                if stats["over_limit"]:
                    detail += f"; {stats['over_limit']} dòng vượt giới hạn URL"
                if stop_reason:
                    detail += f"; dừng sớm: {stop_reason}"
                set_stage(scan_id, "katana", "partial" if stop_reason or stats["over_limit"] else "completed", detail, crawl_count)
        else:
            set_stage(scan_id, "katana", "skipped", "No live web origins")
        check_cancel(scan_id)

        if url_candidates and origins:
            # Probe only paths and parameter names, never archived token values.
            probe_file = write_lines(scan_id, "historical_probe_urls.txt", sorted(url_candidates)[:policy.max_urls])
            result = run_tool(scan_id, "historical_probe", ["httpx", "-l", str(probe_file), "-j", "-sc", "-location", "-e", "private-ips", "-rl", str(policy.http_rate_per_second), "-t", "3"])
            path, stop_reason = usable_tool_path(scan_id, "historical_probe", result)
            if path:
                count = ingest_historical_probe(scan_id, path, scope)
                set_stage(scan_id, "historical_probe", "partial" if stop_reason else "completed",
                          f"{count} endpoint có HTTP response" + (f"; dừng sớm: {stop_reason}" if stop_reason else ""), count)
        else:
            set_stage(scan_id, "historical_probe", "skipped", "No historical URLs or live origins")
        check_cancel(scan_id)

        open_ports: dict[str, set[int]] = {}
        if scan.profile != "passive" and policy.allow_port_scan and approved_ips:
            ip_file = write_lines(scan_id, "approved_ips.txt", sorted(approved_ips))
            path = run_tool(scan_id, "naabu", ["naabu", "-list", str(ip_file), "-scan-type", "c", "-p", "21,22,25,53,80,110,143,443,445,587,993,995,1433,3306,3389,5432,6379,8080,8443,9000,9200", "-rate", str(policy.port_rate_per_second), "-j"])
            count = 0
            for row in read_jsonl(path):
                ip = str(row.get("ip") or row.get("host") or "")
                port = row.get("port")
                if scope.ip_allowed(ip) and isinstance(port, int):
                    count += int(add_observation(scan_id, "network.port", f"{ip}:{port}", "naabu", {"ip": ip, "port": port, "protocol": "tcp"}))
                    open_ports.setdefault(ip, set()).add(port)
            if path:
                set_stage(scan_id, "naabu", "completed", count=count)
        else:
            if not policy.allow_port_scan:
                reason = "Chưa bật quyền quét cổng trong policy dự án"
            elif not target.allow_ips:
                reason = "Chưa khai báo IP/CIDR public được chương trình cho phép"
            else:
                reason = "Không có IP DNS đã phân giải khớp IP/CIDR được phép"
            set_stage(scan_id, "naabu", "skipped", reason)
        check_cancel(scan_id)

        if scan.profile == "deep" and policy.allow_service_scan and open_ports:
            selected = sorted(open_ports)[:policy.max_port_hosts]
            ip_file = write_lines(scan_id, "service_ips.txt", selected)
            ports = sorted({port for ip in selected for port in open_ports[ip]})
            report = artifact_dir(scan_id) / "nmap.xml"
            path = run_tool(scan_id, "nmap", ["nmap", "-Pn", "-sT", "-sV", "--version-light", "--open", "--max-rate", str(policy.port_rate_per_second), "-p", ",".join(map(str, ports)), "-iL", str(ip_file), "-oX", str(report)])
            count = 0
            if path:
                for row in parse_nmap(report):
                    if scope.ip_allowed(row["ip"]):
                        count += int(add_observation(scan_id, "network.service", f"{row['ip']}:{row['port']}", "nmap", row))
                set_stage(scan_id, "nmap", "completed", count=count)
        else:
            if scan.profile != "deep":
                reason = "Chỉ chạy trong profile Deep"
            elif not policy.allow_service_scan:
                reason = "Chưa bật Nmap service detection"
            elif not policy.allow_port_scan or not target.allow_ips:
                reason = "Cần bật quét cổng và khai báo IP/CIDR public được phép"
            else:
                reason = "Naabu chưa tìm thấy cổng mở trên IP được phép"
            set_stage(scan_id, "nmap", "skipped", reason)
        check_cancel(scan_id)

        if scan.profile == "deep" and policy.allow_path_scan and origins:
            origin_file = write_lines(scan_id, "path_origins.txt", sorted(origins))
            report = artifact_dir(scan_id) / "dirsearch-report.json"
            path = run_tool(scan_id, "dirsearch", ["dirsearch", "-l", str(origin_file), "-w", "/app/wordlists/paths.txt", "--max-rate", str(policy.path_rate_per_second), "--output-formats", "json", "--output-file", str(report), "--no-color"])
            count = 0
            missing = 0
            if path:
                for row in parse_dirsearch(report):
                    url = row["url"]
                    if scope.url_allowed(url):
                        try:
                            status_code = int(row["status"])
                        except (TypeError, ValueError):
                            continue
                        kind = "http.path_probe" if status_code == 404 else "http.endpoint"
                        added = add_observation(scan_id, kind, safe_url(url), "dirsearch", {"status_code": status_code, "length": row["length"]})
                        if added:
                            missing += int(status_code == 404)
                            count += int(status_code != 404)
                        path_name = urlsplit(url).path.lower()
                        if status_code == 200 and path_name.endswith(("/.env", "/.git/config", "/backup.sql")):
                            add_finding(scan_id, safe_url(url), "Potential sensitive file exposure", "medium", "low", "dirsearch", "A sensitive-looking path returned HTTP 200. Verify content and rule out a custom 404 page before reporting.", row)
                set_stage(scan_id, "dirsearch", "completed", f"{count} endpoint có phản hồi; {missing} đường dẫn trả 404", count=count + missing)
        else:
            set_stage(scan_id, "dirsearch", "skipped", "Requires deep profile, path permission and live web origins")
        check_cancel(scan_id)

        if scan.profile == "deep" and policy.allow_nuclei and origins:
            selected = select_templates(policy)
            template_rows = selected["templates"]
            selection = {"mode": policy.nuclei_mode, "presets": policy.nuclei_presets,
                         "advanced": policy.nuclei_advanced.model_dump(),
                         "timeout_minutes": policy.nuclei_timeout_minutes,
                         "catalog_version": selected["catalog_version"],
                         "catalog_size": selected["catalog_size"],
                         "excluded": selected["excluded"], "missing_ids": selected["missing_ids"],
                         "template_count": len(template_rows), "template_ids": [item["id"] for item in template_rows],
                         "target_count": len(origins)}
            (artifact_dir(scan_id) / "nuclei-selection.json").write_text(
                json.dumps(selection, ensure_ascii=False, indent=2), encoding="utf-8")
            if not selected["catalog_version"]:
                set_stage(scan_id, "nuclei", "failed", "Nuclei template catalog chưa được cài hoặc không truy cập được")
            elif policy.nuclei_mode != "default" and not template_rows:
                set_stage(scan_id, "nuclei", "failed", "Không có template phù hợp trong catalog; xem nuclei-selection.json")
            else:
                base = ["nuclei", "-j", "-rl", str(policy.http_rate_per_second), "-c", "2",
                        "-dr", "-lna", "-duc", "-etags", "dos,bruteforce,local" + ("" if policy.nuclei_advanced.dast else ",fuzz")]
                if not policy.nuclei_advanced.oast:
                    base.append("-ni")
                if policy.nuclei_advanced.headless:
                    base.extend(["-headless", "-sc", "-headc", "1"])
                if policy.nuclei_advanced.code:
                    base.append("-code")
                if policy.nuclei_advanced.dast:
                    base.append("-dast")
                web_protocols = "http" + (",headless" if policy.nuclei_advanced.headless else "") + (",code" if policy.nuclei_advanced.code else "")
                web_rows = [item for item in template_rows if set(item["protocols"]).intersection({"http", "headless", "code"})]
                host_rows = [item for item in template_rows if set(item["protocols"]).intersection({"dns", "ssl"})]
                jobs = []
                origin_file = write_lines(scan_id, "nuclei_origins.txt", sorted(origins))
                if policy.nuclei_mode == "default" or web_rows:
                    args = base + ["-pt", web_protocols, "-l", str(origin_file)]
                    if policy.nuclei_mode != "default":
                        ids = write_lines(scan_id, "nuclei_web_template_ids.txt", [item["id"] for item in web_rows])
                        args += ["-id", str(ids)]
                    jobs.append(("nuclei", args))
                if host_rows and policy.nuclei_mode != "default":
                    host_file = write_lines(scan_id, "nuclei_hosts.txt", sorted({urlsplit(x).hostname for x in origins if urlsplit(x).hostname}))
                    ids = write_lines(scan_id, "nuclei_host_template_ids.txt", [item["id"] for item in host_rows])
                    jobs.append(("nuclei_hosts", base + ["-pt", "dns,ssl", "-l", str(host_file), "-id", str(ids)]))
                count = 0
                successful = 0
                for name, args in jobs:
                    path = run_tool(scan_id, name, args, timeout=policy.nuclei_timeout_minutes * 60)
                    if path:
                        successful += 1
                    partial_path = path or artifact_dir(scan_id) / f"{name}.jsonl"
                    for row in read_jsonl(partial_path):
                        count += int(nuclei_result(scan_id, row, scope, f"{name}.jsonl"))
                status = "completed" if successful == len(jobs) and jobs else "partial" if successful else "failed"
                if selected["missing_ids"] and status == "completed":
                    status = "partial"
                detail = f"{len(origins)} web origin; {len(template_rows) if policy.nuclei_mode != 'default' else 'Nuclei default'} template; {count} match"
                if selected["missing_ids"]:
                    detail += f"; {len(selected['missing_ids'])} ID không có trong catalog"
                set_stage(scan_id, "nuclei", status, detail, count)
        else:
            if scan.profile != "deep":
                reason = "Chỉ chạy trong profile Deep"
            elif not policy.allow_nuclei:
                reason = "Chưa bật Nuclei trong policy dự án"
            else:
                reason = "Không có web origin còn truy cập được"
            set_stage(scan_id, "nuclei", "skipped", reason)

        with SessionLocal() as db:
            current = db.get(Scan, scan_id)
            current.state = "completed"
            current.stage = "completed"
            current.finished_at = utcnow()
            db.commit()
    except ScanCancelled:
        with SessionLocal() as db:
            current = db.get(Scan, scan_id)
            current.state = "cancelled"
            current.stage = "cancelled"
            current.finished_at = utcnow()
            db.commit()
    except Exception as exc:
        with SessionLocal() as db:
            current = db.get(Scan, scan_id)
            current.state = "failed"
            current.stage = "failed"
            current.error = f"{type(exc).__name__}: {exc}"
            current.finished_at = utcnow()
            db.commit()
    finally:
        write_manifest(scan_id)
