import csv
import hmac
import io
import ipaddress
import json
import re
import unicodedata
from contextlib import asynccontextmanager
from collections import Counter
from datetime import timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from .config import ADMIN_TOKEN, ARTIFACT_DIR
from .db import get_db, init_db
from .models import Finding, Observation, Project, Scan, Schedule, utcnow
from .schemas import Policy, ProjectEdit, ProjectIn, ScanIn, ScheduleIn
from .nuclei_presets import PRESETS, preview as nuclei_preview
from .scope import Scope, normalize_domain, valid_pattern
from .tasks import run_scan_task

@asynccontextmanager
async def lifespan(_app: FastAPI):
    if not ADMIN_TOKEN or len(ADMIN_TOKEN) < 20:
        raise RuntimeError("ADMIN_TOKEN must contain at least 20 characters")
    init_db()
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    yield


app = FastAPI(title="Recon Workbench API", version="0.1.0", lifespan=lifespan)


def authorized(authorization: str | None = Header(default=None)):
    supplied = authorization.removeprefix("Bearer ") if authorization else ""
    if not ADMIN_TOKEN or not hmac.compare_digest(supplied, ADMIN_TOKEN):
        raise HTTPException(401, "Invalid token")


def project_data(project: Project) -> dict:
    return {
        "id": project.id, "name": project.name, "root_domain": project.root_domain,
        "allow_domains": project.allow_domains, "deny_domains": project.deny_domains,
        "allow_ips": project.allow_ips, "policy": Policy.model_validate(project.policy).model_dump(),
        "active": project.active, "created_at": project.created_at.isoformat(),
    }


def scan_data(scan: Scan) -> dict:
    return {
        "id": scan.id, "project_id": scan.project_id, "profile": scan.profile,
        "state": scan.state, "stage": scan.stage, "coverage": scan.coverage or {},
        "error": scan.error, "cancel_requested": scan.cancel_requested,
        "created_at": scan.created_at, "started_at": scan.started_at,
        "finished_at": scan.finished_at,
    }


def observation_data(obs: Observation, project_id: str | None = None) -> dict:
    return {
        "schema_version": "1.0", "type": obs.kind, "asset": obs.asset,
        "scan_id": obs.scan_id, "project_id": project_id,
        "observed_at": obs.observed_at.isoformat(),
        "source": obs.source, "discovered_from": obs.discovered_from,
        "evidence_ref": obs.evidence_ref,
        "data": obs.data,
    }


def finding_data(item: Finding) -> dict:
    return {
        "id": item.id, "scan_id": item.scan_id, "asset": item.asset,
        "title": item.title, "severity": item.severity, "confidence": item.confidence,
        "source": item.source, "description": item.description,
        "evidence": item.evidence, "observed_at": item.observed_at,
    }


def finding_priority():
    return case((Finding.severity == "critical", 0), (Finding.severity == "high", 1),
                (Finding.severity == "medium", 2), (Finding.severity == "low", 3),
                (Finding.severity == "info", 4), else_=5)


def scan_filename(scan: Scan, project: dict, extension: str, kind: str | None = None) -> str:
    ascii_name = unicodedata.normalize("NFKD", project["name"]).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_name.lower()).strip("-")[:48]
    if not slug:
        slug = re.sub(r"[^a-z0-9]+", "-", project["root_domain"].lower()).strip("-")[:48]
    suffix = f"-{re.sub(r'[^a-z0-9]+', '-', kind.lower()).strip('-')}" if kind else ""
    return f"{slug}-{scan.created_at:%Y-%m-%d}-{scan.profile}-{scan.id[:8]}{suffix}.{extension}"


def get_project(db: Session, project_id: str) -> Project:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    return project


def get_scan(db: Session, scan_id: str) -> Scan:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


def validate_project_input(body: ProjectIn):
    root = normalize_domain(body.root_domain)
    allow = [valid_pattern(p) for p in (body.allow_domains or [root])]
    deny = [valid_pattern(p) for p in body.deny_domains]
    networks = [str(ipaddress.ip_network(p, strict=False)) for p in body.allow_ips]
    if any(not ipaddress.ip_network(p).network_address.is_global for p in networks):
        raise ValueError("Only public IP ranges may be allowed")
    candidate = Project(name=body.name, root_domain=root, allow_domains=allow,
                        deny_domains=deny, allow_ips=networks, policy=body.policy.model_dump())
    if not Scope(candidate).host_allowed(root):
        raise ValueError("Root domain must be allowed")
    return candidate


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/nuclei/presets", dependencies=[Depends(authorized)])
def nuclei_presets():
    return [{"id": key, "label": value["label"]} for key, value in PRESETS.items()]


@app.post("/api/nuclei/preview", dependencies=[Depends(authorized)])
def preview_nuclei(policy: Policy, project_id: str | None = None,
                   offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200),
                   db: Session = Depends(get_db)):
    target_count = 0
    if project_id:
        get_project(db, project_id)
        latest = db.scalar(select(Scan).where(Scan.project_id == project_id, Scan.state == "completed")
                           .order_by(Scan.created_at.desc()).limit(1))
        if latest:
            target_count = db.scalar(select(func.count()).select_from(Observation).where(
                Observation.scan_id == latest.id, Observation.kind == "http.origin")) or 0
    return nuclei_preview(policy, target_count, offset, limit)


@app.get("/api/projects", dependencies=[Depends(authorized)])
def list_projects(db: Session = Depends(get_db)):
    return [project_data(p) for p in db.scalars(select(Project).order_by(Project.created_at.desc())).all()]


@app.post("/api/projects", dependencies=[Depends(authorized)], status_code=201)
def create_project(body: ProjectIn, db: Session = Depends(get_db)):
    try:
        project = validate_project_input(body)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    db.add(project)
    db.commit()
    return project_data(project)


@app.get("/api/projects/{project_id}", dependencies=[Depends(authorized)])
def read_project(project_id: str, db: Session = Depends(get_db)):
    return project_data(get_project(db, project_id))


@app.put("/api/projects/{project_id}", dependencies=[Depends(authorized)])
def update_project(project_id: str, body: ProjectEdit, db: Session = Depends(get_db)):
    project = get_project(db, project_id)
    active_scan = db.scalar(select(Scan.id).where(Scan.project_id == project_id, Scan.state.in_(["queued", "running"])).limit(1))
    if active_scan:
        raise HTTPException(409, "Wait for the active scan to finish before editing scope")
    try:
        valid = validate_project_input(body)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    project.name = valid.name
    project.root_domain = valid.root_domain
    project.allow_domains = valid.allow_domains
    project.deny_domains = valid.deny_domains
    project.allow_ips = valid.allow_ips
    project.policy = valid.policy
    project.active = body.active
    db.commit()
    return project_data(project)


@app.get("/api/projects/{project_id}/scans", dependencies=[Depends(authorized)])
def list_scans(project_id: str, db: Session = Depends(get_db)):
    get_project(db, project_id)
    scans = db.scalars(select(Scan).where(Scan.project_id == project_id).order_by(Scan.created_at.desc()).limit(100)).all()
    return [scan_data(s) for s in scans]


@app.post("/api/projects/{project_id}/scans", dependencies=[Depends(authorized)], status_code=202)
def create_scan(project_id: str, body: ScanIn, db: Session = Depends(get_db)):
    project = get_project(db, project_id)
    if not project.active:
        raise HTTPException(409, "Project inactive")
    running = db.scalar(select(Scan.id).where(Scan.project_id == project_id, Scan.state.in_(["queued", "running"])).limit(1))
    if running:
        raise HTTPException(409, "A scan is already queued or running")
    scan = Scan(project_id=project_id, profile=body.profile, project_snapshot=project_data(project))
    db.add(scan)
    db.commit()
    try:
        run_scan_task.delay(scan.id)
    except Exception as exc:
        scan.state = "failed"
        scan.error = f"Queue unavailable: {exc}"
        db.commit()
        raise HTTPException(503, "Worker queue unavailable") from exc
    return scan_data(scan)


@app.get("/api/scans/{scan_id}", dependencies=[Depends(authorized)])
def read_scan(scan_id: str, db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id)
    counts = dict(db.execute(select(Observation.kind, func.count()).where(Observation.scan_id == scan_id).group_by(Observation.kind)).all())
    findings = db.scalar(select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id))
    project = scan.project_snapshot or project_data(get_project(db, scan.project_id))
    subdomains = db.scalar(select(func.count()).select_from(Observation).where(
        Observation.scan_id == scan_id, Observation.kind == "domain", Observation.asset != project["root_domain"]
    ))
    return {**scan_data(scan), "counts": counts, "subdomain_count": subdomains, "finding_count": findings}


@app.post("/api/scans/{scan_id}/cancel", dependencies=[Depends(authorized)])
def cancel_scan(scan_id: str, db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id)
    if scan.state not in ("queued", "running"):
        raise HTTPException(409, "Scan is not active")
    scan.cancel_requested = True
    db.commit()
    return scan_data(scan)


@app.get("/api/scans/{scan_id}/observations", dependencies=[Depends(authorized)])
def list_observations(scan_id: str, kind: str | None = None, limit: int = Query(100, ge=1, le=1000),
                      offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id)
    query = select(Observation).where(Observation.scan_id == scan_id)
    if kind:
        query = query.where(Observation.kind == kind)
    items = db.scalars(query.order_by(Observation.asset).offset(offset).limit(limit)).all()
    return [observation_data(x, scan.project_id) for x in items]


@app.get("/api/scans/{scan_id}/observations/page", dependencies=[Depends(authorized)])
def page_observations(scan_id: str, kind: str | None = None, search: str = Query("", max_length=200),
                      exclude_asset: str | None = None, limit: int = Query(50, ge=1, le=200),
                      offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id)
    conditions = [Observation.scan_id == scan_id]
    if kind:
        conditions.append(Observation.kind == kind)
    if exclude_asset:
        conditions.append(Observation.asset != exclude_asset)
    if search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        conditions.append(or_(Observation.asset.ilike(pattern, escape="\\"),
                              Observation.source.ilike(pattern, escape="\\")))
    total = db.scalar(select(func.count()).select_from(Observation).where(*conditions)) or 0
    rows = db.scalars(select(Observation).where(*conditions).order_by(Observation.asset, Observation.id)
                      .offset(offset).limit(limit)).all()
    items = [observation_data(row, scan.project_id) for row in rows]
    domain_assets = [row.asset for row in rows if row.kind == "domain"]
    if domain_assets:
        dns_rows = db.scalars(select(Observation).where(Observation.scan_id == scan_id,
                              Observation.kind == "dns.record", Observation.asset.in_(domain_assets))).all()
        dns_by_host = {row.asset: row.data for row in dns_rows}
        for item in items:
            if item["type"] == "domain":
                item["related_dns"] = dns_by_host.get(item["asset"])
    historical_assets = [row.asset for row in rows if row.kind == "historical_url"]
    if historical_assets:
        probes = db.scalars(select(Observation).where(Observation.scan_id == scan_id,
                            Observation.kind == "http.endpoint", Observation.source == "historical_probe",
                            Observation.asset.in_(historical_assets))).all()
        probe_by_url = {row.asset: row.data for row in probes}
        for item in items:
            if item["type"] == "historical_url":
                item["live_probe"] = probe_by_url.get(item["asset"])
    return {"items": items,
            "total": total, "limit": limit, "offset": offset}


@app.get("/api/scans/{scan_id}/findings", dependencies=[Depends(authorized)])
def list_findings(scan_id: str, db: Session = Depends(get_db)):
    get_scan(db, scan_id)
    return [finding_data(x) for x in db.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(finding_priority(), Finding.title)).all()]


def previous_scan(db: Session, scan: Scan) -> Scan | None:
    return db.scalar(select(Scan).where(Scan.project_id == scan.project_id, Scan.state == "completed", Scan.created_at < scan.created_at).order_by(Scan.created_at.desc()).limit(1))


@app.get("/api/scans/{scan_id}/changes", dependencies=[Depends(authorized)])
def scan_changes(scan_id: str, db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id)
    previous = previous_scan(db, scan)
    if not previous:
        return {"previous_scan_id": None, "added": [], "removed": [], "status": "baseline"}
    if scan.state != "completed":
        return {"previous_scan_id": previous.id, "added": [], "removed": [], "status": "pending"}
    current = {(kind, asset, source) for kind, asset, source in db.execute(select(Observation.kind, Observation.asset, Observation.source).where(Observation.scan_id == scan.id))}
    prior = {(kind, asset, source) for kind, asset, source in db.execute(select(Observation.kind, Observation.asset, Observation.source).where(Observation.scan_id == previous.id))}
    comparable = {name for name, stage in (scan.coverage or {}).items() if stage.get("status") == "completed" and (previous.coverage or {}).get(name, {}).get("status") == "completed"}
    comparable.add("project")
    encode = lambda values: [{"type": kind, "asset": asset} for kind, asset in sorted(values)[:1000]]
    current_assets = {(kind, asset) for kind, asset, _ in current}
    prior_assets = {(kind, asset) for kind, asset, _ in prior}
    added = current_assets - prior_assets
    removed = {(kind, asset) for kind, asset, source in prior if (kind, asset) not in current_assets and ("urlfinder" if kind == "historical_url" and source != "wayback" else source) in comparable}
    return {"previous_scan_id": previous.id, "added": encode(added), "removed": encode(removed), "status": "ready"}


@app.get("/api/scans/{scan_id}/report", dependencies=[Depends(authorized)])
def scan_report(scan_id: str, db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id)
    project = scan.project_snapshot or project_data(get_project(db, scan.project_id))
    counts = dict(db.execute(select(Observation.kind, func.count()).where(Observation.scan_id == scan_id).group_by(Observation.kind)).all())
    findings = [finding_data(x) for x in db.scalars(select(Finding).where(Finding.scan_id == scan_id)
                .order_by(finding_priority(), Finding.title)).all()]
    previous = previous_scan(db, scan)
    samples = {}
    for kind in sorted(counts):
        rows = db.scalars(select(Observation).where(Observation.scan_id == scan_id, Observation.kind == kind).order_by(Observation.asset).limit(100)).all()
        samples[kind] = [observation_data(row, scan.project_id) for row in rows]
    return {"schema_version": "1.0", "project": project, "scan": scan_data(scan),
            "counts": counts, "asset_samples": samples, "findings": findings,
            "changes": scan_changes(scan_id, db), "previous_scan_id": previous.id if previous else None,
            "limitations": ["Coverage reflects configured sources and scan budgets, not every possible asset.",
            "Historical URLs require a separate live probe; missing results are not proof of absence.",
            "Katana discovered URLs without an HTTP response are listed separately from confirmed endpoints."]}


@app.get("/api/scans/{scan_id}/report.md", dependencies=[Depends(authorized)])
def scan_report_markdown(scan_id: str, db: Session = Depends(get_db)):
    report = scan_report(scan_id, db)
    project, scan = report["project"], report["scan"]
    scan_record = get_scan(db, scan_id)
    lines = [f"# Báo cáo recon: {project['name']}", "", f"- Domain gốc: {project['root_domain']}",
             f"- Scan: {scan['id']} ({scan['profile']}, {scan['state']})", f"- Bắt đầu: {scan['started_at']}",
             "", "## Độ phủ pipeline", "", "| Bước | Trạng thái | Số mục | Chi tiết |", "|---|---|---:|---|"]
    for name, value in scan["coverage"].items():
        detail = str(value.get("detail", "")).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {name} | {value.get('status')} | {value.get('count', 0)} | {detail} |")
    gaps = [(name, value) for name, value in scan["coverage"].items()
            if value.get("status") in ("failed", "partial")
            or (scan["profile"] == "deep" and name in ("naabu", "nmap", "nuclei") and value.get("status") == "skipped")]
    if gaps:
        lines += ["", f"**Độ phủ chưa đầy đủ: {len(gaps)} bước cần kiểm tra.**", "", "## Bước cần xử lý", ""]
        for name, value in gaps:
            lines.append(f"- **{name}** ({value['status']}): {value.get('detail') or 'Xem artifact và policy dự án.'}")
    lines += ["", "## Tổng số observation", "", "| Loại | Số lượng |", "|---|---:|"]
    lines += [f"| {kind} | {count} |" for kind, count in sorted(report["counts"].items())]
    lines += ["", "## Tài sản và endpoint", ""]
    for kind, items in report["asset_samples"].items():
        lines += [f"### {kind} ({report['counts'][kind]})", "", "| Tài sản | Nguồn | Chi tiết |", "|---|---|---|"]
        for item in items:
            asset = item["asset"].replace("|", "\\|").replace("\n", " ")
            detail = json.dumps(item["data"], ensure_ascii=False, default=str).replace("|", "\\|")
            lines.append(f"| {asset} | {item['source']} | {detail[:180]} |")
        if report["counts"][kind] > len(items):
            lines += ["", f"Còn {report['counts'][kind] - len(items)} bản ghi; tải JSONL hoặc CSV để xem đầy đủ."]
        lines.append("")
    changes = report["changes"]
    lines += ["## Thay đổi so với lần quét trước", "", f"- Bản ghi mới: {len(changes['added'])}",
              f"- Không thấy lại trong các bước so sánh được: {len(changes['removed'])}", ""]
    lines += ["## Finding cần xác minh", ""]
    if report["findings"]:
        for item in report["findings"]:
            evidence = item.get("evidence") or {}
            lines += [f"### {item['title']}", "", f"- Asset: {item['asset']}", f"- Severity: {item['severity']}",
                      f"- Confidence: {item['confidence']}", f"- Source: {item['source']}", "", item["description"], ""]
            if item["source"] == "nuclei":
                lines += [f"- Template ID: {evidence.get('template_id', '—')}",
                          f"- Matcher: {evidence.get('matcher_name', '—')}",
                          f"- Evidence: {evidence.get('evidence_summary', '—')}",
                          f"- Raw: {evidence.get('artifact', 'nuclei.jsonl')}", ""]
    else:
        lines.append("Chưa có finding được ghi nhận; điều này không chứng minh mục tiêu không có lỗ hổng.")
    lines += ["", "## Giới hạn", ""] + [f"- {x}" for x in report["limitations"]]
    filename = scan_filename(scan_record, project, "md")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown",
                             headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                      "X-Scan-ID": scan_id, "Cache-Control": "no-store"})


@app.get("/api/scans/{scan_id}/report.pdf", dependencies=[Depends(authorized)])
def scan_report_pdf(scan_id: str, download: bool = False, db: Session = Depends(get_db)):
    from .report_pdf import render_report_pdf

    report = scan_report(scan_id, db)
    scan = get_scan(db, scan_id)
    filename = scan_filename(scan, report["project"], "pdf")
    disposition = "attachment" if download else "inline"
    return Response(render_report_pdf(report), media_type="application/pdf",
                    headers={"Content-Disposition": f'{disposition}; filename="{filename}"',
                             "X-Scan-ID": scan_id, "Cache-Control": "no-store"})


@app.get("/api/scans/{scan_id}/export", dependencies=[Depends(authorized)])
def export_observations(scan_id: str, format: str = Query("jsonl", pattern="^(jsonl|csv|txt)$"),
                        kind: str | None = None, db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id)
    project = scan.project_snapshot or project_data(get_project(db, scan.project_id))
    query = select(Observation).where(Observation.scan_id == scan_id)
    if kind:
        query = query.where(Observation.kind == kind)
    rows = db.scalars(query.order_by(Observation.kind, Observation.asset)).all()
    stream = io.StringIO()
    if format == "jsonl":
        for item in rows:
            stream.write(json.dumps(observation_data(item, scan.project_id), ensure_ascii=False, default=str) + "\n")
        media = "application/x-ndjson"
    elif format == "csv":
        writer = csv.writer(stream)
        writer.writerow(["type", "asset", "source", "observed_at", "data_json"])
        for item in rows:
            writer.writerow([item.kind, item.asset, item.source, item.observed_at.isoformat(), json.dumps(item.data, ensure_ascii=False)])
        media = "text/csv"
    else:
        for item in rows:
            stream.write(item.asset + "\n")
        media = "text/plain"
    return PlainTextResponse(stream.getvalue(), media_type=media,
                             headers={"Content-Disposition": f'attachment; filename="{scan_filename(scan, project, format, kind)}"',
                                      "X-Scan-ID": scan_id})


@app.get("/api/scans/{scan_id}/artifacts", dependencies=[Depends(authorized)])
def list_artifacts(scan_id: str, db: Session = Depends(get_db)):
    get_scan(db, scan_id)
    folder = ARTIFACT_DIR / scan_id
    return [{"name": file.name, "size": file.stat().st_size} for file in sorted(folder.iterdir()) if file.is_file()] if folder.exists() else []


@app.get("/api/scans/{scan_id}/artifacts/{filename}", dependencies=[Depends(authorized)])
def download_artifact(scan_id: str, filename: str, db: Session = Depends(get_db)):
    get_scan(db, scan_id)
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", filename):
        raise HTTPException(400, "Invalid filename")
    path = ARTIFACT_DIR / scan_id / filename
    if not path.is_file():
        raise HTTPException(404, "Artifact not found")
    return FileResponse(path, filename=filename)


@app.get("/api/projects/{project_id}/schedules", dependencies=[Depends(authorized)])
def list_schedules(project_id: str, db: Session = Depends(get_db)):
    get_project(db, project_id)
    items = db.scalars(select(Schedule).where(Schedule.project_id == project_id)).all()
    return [{"id": x.id, "profile": x.profile, "interval_minutes": x.interval_minutes,
             "enabled": x.enabled, "next_run_at": x.next_run_at} for x in items]


@app.post("/api/projects/{project_id}/schedules", dependencies=[Depends(authorized)], status_code=201)
def create_schedule(project_id: str, body: ScheduleIn, db: Session = Depends(get_db)):
    get_project(db, project_id)
    item = Schedule(project_id=project_id, profile=body.profile, interval_minutes=body.interval_minutes,
                    enabled=body.enabled, next_run_at=utcnow() + timedelta(minutes=body.interval_minutes))
    db.add(item)
    db.commit()
    return {"id": item.id, "profile": item.profile, "interval_minutes": item.interval_minutes,
            "enabled": item.enabled, "next_run_at": item.next_run_at}


@app.delete("/api/schedules/{schedule_id}", dependencies=[Depends(authorized)], status_code=204)
def delete_schedule(schedule_id: str, db: Session = Depends(get_db)):
    item = db.get(Schedule, schedule_id)
    if not item:
        raise HTTPException(404, "Schedule not found")
    db.delete(item)
    db.commit()
