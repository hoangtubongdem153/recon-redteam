"""Resolve Nuclei presets against the templates installed in this deployment."""
import hashlib
import os
import threading
import time
from pathlib import Path

import yaml

from .schemas import Policy

TEMPLATE_DIR = Path(os.getenv("NUCLEI_TEMPLATE_DIR", "/home/recon/nuclei-templates"))
PRESETS = {
    "technology": {"label": "Nhận diện công nghệ", "tags": {"tech", "technology", "fingerprint"}, "protocols": {"http"}},
    "exposure": {"label": "Lộ thông tin", "tags": {"exposure", "exposures", "config", "token-spray"}, "protocols": {"http"}},
    "misconfiguration": {"label": "Sai cấu hình Web", "tags": {"misconfig", "misconfiguration"}, "protocols": {"http"}},
    "vulnerability": {"label": "CVE / lỗ hổng Web", "tags": {"cve", "vuln", "vulnerability"}, "protocols": {"http"}},
    "tls_dns": {"label": "TLS / DNS", "tags": {"tls", "ssl", "dns"}, "protocols": {"ssl", "dns"}},
}
BLOCKED_TAGS = {"dos", "bruteforce", "local", "fuzz"}
_CACHE = (0.0, None)
_CACHE_LOCK = threading.Lock()


def _tags(value) -> set[str]:
    if isinstance(value, str):
        return {part.strip().lower() for part in value.split(",") if part.strip()}
    if isinstance(value, list):
        return {str(part).strip().lower() for part in value if str(part).strip()}
    return set()


def catalog() -> dict:
    global _CACHE
    if _CACHE[1] is not None and time.monotonic() - _CACHE[0] < (180 if _CACHE[1]["entries"] else 5):
        return _CACHE[1]
    with _CACHE_LOCK:
        if _CACHE[1] is not None and time.monotonic() - _CACHE[0] < (180 if _CACHE[1]["entries"] else 5):
            return _CACHE[1]
        return _read_catalog()


def _read_catalog() -> dict:
    global _CACHE
    entries = {}
    checksum = hashlib.sha256()
    if TEMPLATE_DIR.exists():
        for path in sorted(TEMPLATE_DIR.rglob("*.yaml")):
            try:
                stat = path.stat()
                checksum.update(f"{path.relative_to(TEMPLATE_DIR)}:{stat.st_mtime_ns}:{stat.st_size}\n".encode())
                if stat.st_size > 1_000_000:
                    continue
                raw = path.read_text(encoding="utf-8")
                item = yaml.load(raw, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
                if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                    continue
                info = item.get("info") or {}
                if not isinstance(info, dict):
                    continue
                protocols = {key for key in ("http", "dns", "ssl", "headless", "code") if key in item}
                template_id = item["id"]
                entries[template_id] = {
                    "id": template_id,
                    "name": str(info.get("name") or template_id)[:180],
                    "severity": str(info.get("severity") or "info").lower(),
                    "tags": sorted(_tags(info.get("tags"))),
                    "protocols": sorted(protocols),
                    "path": str(path.relative_to(TEMPLATE_DIR)),
                    "oast": "{{interactsh-url}}" in raw,
                }
            except (OSError, UnicodeError, yaml.YAMLError):
                continue
    result = {"entries": entries, "version": checksum.hexdigest()[:16] if entries else None}
    _CACHE = (time.monotonic(), result)
    return result


def select_templates(policy: Policy, records: dict | None = None) -> dict:
    records = records or catalog()
    entries = records["entries"]
    selected = []
    excluded = {"blocked_tag": 0, "advanced_disabled": 0, "duplicate": 0}
    by_preset = {}
    if policy.nuclei_mode == "manual":
        ids = list(dict.fromkeys(policy.nuclei_template_ids))
        selected = [entries[item] for item in ids if item in entries]
        missing = [item for item in ids if item not in entries]
    else:
        missing = []
        if policy.nuclei_mode == "default":
            protocols = {"http"}
            if policy.nuclei_advanced.headless:
                protocols.add("headless")
            if policy.nuclei_advanced.code:
                protocols.add("code")
            candidates = [("default", item) for item in entries.values() if protocols.intersection(item["protocols"])]
        else:
            candidates = []
            for preset in policy.nuclei_presets:
                spec = PRESETS[preset]
                protocols = spec["protocols"] | ({"headless", "code"} if preset != "tls_dns" else set())
                matches = [item for item in entries.values() if
                           spec["tags"].intersection(item["tags"]) and
                           protocols.intersection(item["protocols"])]
                if preset == "vulnerability" and policy.nuclei_advanced.dast:
                    matches += [item for item in entries.values() if "fuzz" in item["tags"] and "http" in item["protocols"]]
                by_preset[preset] = len(matches)
                candidates.extend((preset, item) for item in matches)
        seen = set()
        for _, item in candidates:
            tags = set(item["tags"])
            if tags.intersection(BLOCKED_TAGS - ({"fuzz"} if policy.nuclei_advanced.dast else set())):
                excluded["blocked_tag"] += 1
                continue
            if ("headless" in item["protocols"] and not policy.nuclei_advanced.headless or
                "code" in item["protocols"] and not policy.nuclei_advanced.code or
                item["oast"] and not policy.nuclei_advanced.oast):
                excluded["advanced_disabled"] += 1
                continue
            if item["id"] in seen:
                excluded["duplicate"] += 1
                continue
            seen.add(item["id"])
            selected.append(item)
    if policy.nuclei_mode == "manual":
        allowed = []
        for item in selected:
            tags = set(item["tags"])
            if tags.intersection(BLOCKED_TAGS - ({"fuzz"} if policy.nuclei_advanced.dast else set())):
                excluded["blocked_tag"] += 1
            elif ("headless" in item["protocols"] and not policy.nuclei_advanced.headless or
                  "code" in item["protocols"] and not policy.nuclei_advanced.code or
                  item["oast"] and not policy.nuclei_advanced.oast):
                excluded["advanced_disabled"] += 1
            else:
                allowed.append(item)
        selected = allowed
    return {"templates": selected, "missing_ids": missing, "excluded": excluded,
            "by_preset": by_preset, "catalog_version": records["version"],
            "catalog_size": len(entries)}


def preview(policy: Policy, target_count: int = 0, offset: int = 0, limit: int = 50) -> dict:
    result = select_templates(policy)
    count = len(result["templates"])
    work = max(1, target_count) * count
    load = "high" if count >= 3_000 or work > 10_000 else "medium" if count >= 500 or work > 1_000 else "low"
    return {"mode": policy.nuclei_mode, "catalog_version": result["catalog_version"],
            "catalog_size": result["catalog_size"], "target_count": target_count,
            "template_count": count if policy.nuclei_mode != "default" else None,
            "template_count_estimate": count if policy.nuclei_mode == "default" else None,
            "excluded": result["excluded"], "by_preset": result["by_preset"],
            "missing_ids": result["missing_ids"], "estimated_load": load,
            "templates": result["templates"][offset:offset + limit],
            "note": "Tải ước tính tối thiểu cho một web origin; số request thực tế phụ thuộc từng template. Nuclei có thể loại thêm template khi chạy."}
