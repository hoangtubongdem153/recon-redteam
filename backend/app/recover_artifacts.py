"""Offline recovery of complete JSONL records from interrupted scan artifacts."""
import argparse
import json

from .db import SessionLocal
from .models import Scan
from .scanner import artifact_dir, ingest_historical_probe, ingest_katana, set_stage, write_manifest
from .schemas import Policy
from .scope import Scope


def recover(scan_id: str, dry_run: bool = True) -> dict:
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            raise ValueError("Scan not found")
        if scan.state in ("queued", "running"):
            raise ValueError("Cannot recover an active scan")
        snapshot = scan.project_snapshot
        if not snapshot:
            raise ValueError("Scan has no scope snapshot")
        coverage = dict(scan.coverage or {})
    scope = Scope(type("Snapshot", (), snapshot)())
    policy = Policy.model_validate(snapshot.get("policy") or {})
    folder = artifact_dir(scan_id)
    candidates = {}
    for name in ("katana", "historical_probe"):
        path = folder / f"{name}.jsonl"
        stage = coverage.get(name, {})
        if (path.is_file() and path.stat().st_size and stage.get("status") in ("failed", "partial")
                and "Recovered from artifact" not in str(stage.get("detail") or "")):
            candidates[name] = path
    if dry_run:
        return {"scan_id": scan_id, "dry_run": True,
                "artifacts": {name: {"path": str(path), "bytes": path.stat().st_size} for name, path in candidates.items()}}
    outcome = {"scan_id": scan_id, "dry_run": False, "recovered": {}}
    for name, path in candidates.items():
        if name == "katana":
            stats = ingest_katana(scan_id, path, scope, policy.max_urls)
            count = stats["confirmed"] + stats["discovered"]
            outcome["recovered"][name] = stats
            detail = f"Recovered from artifact: {stats['confirmed']} HTTP responses, {stats['discovered']} discovered URLs"
        else:
            count = ingest_historical_probe(scan_id, path, scope)
            outcome["recovered"][name] = {"confirmed": count}
            detail = f"Recovered from artifact: {count} HTTP responses"
        previous = coverage.get(name, {}).get("detail")
        if previous and "Recovered from artifact" not in previous:
            detail += f"; original stop: {previous}"
        set_stage(scan_id, name, "partial", detail, count)
    if candidates:
        write_manifest(scan_id)
    return outcome


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scan_id")
    parser.add_argument("--apply", action="store_true", help="Import in-scope records without contacting targets")
    args = parser.parse_args()
    print(json.dumps(recover(args.scan_id, dry_run=not args.apply), indent=2))
