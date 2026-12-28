import json
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.api import app  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import Observation, Scan  # noqa: E402
from app import api as api_module, scanner  # noqa: E402


def test_api_and_pipeline_keep_scope_and_report_coverage(monkeypatch):
    init_db()
    fixtures = {
        "subfinder": [{"host": "api.example.com", "source": "crtsh"}, {"host": "api.example.com.evil.test"}],
        "urlfinder": [{"url": "https://api.example.com/v1/users?token=secret", "source": "waybackarchive"},
                      {"url": "https://evil.test/admin", "source": "waybackarchive"}],
        "dnsx": [{"host": "api.example.com", "a": ["8.8.8.8"]}, {"host": "example.com", "a": ["8.8.4.4"]}],
        "httpx": [{"url": "https://api.example.com", "status_code": 200, "title": "API"}],
        "katana": [{"request": {"endpoint": "https://api.example.com/v1/users"}, "response": {"status_code": 200}},
                   {"request": {"endpoint": "https://api.example.com/docs"}, "error": "max depth reached"},
                   {"request": {"endpoint": "https://evil.test/private"}, "response": {"status_code": 200}}],
        "historical_probe": [{"url": "https://api.example.com/v1/users?token=", "status_code": 200}],
    }
    commands = {}

    def fake_tool(scan_id, name, argv, timeout=900):
        commands[name] = argv
        if name == "dirsearch":
            report = scanner.artifact_dir(scan_id) / "dirsearch-report.json"
            report.write_text(json.dumps({"https://api.example.com": [
                {"path": "/health", "status": 200}, {"path": "/missing", "status": 404}
            ]}), encoding="utf-8")
            return report
        if name not in fixtures:
            return None
        path = scanner.artifact_dir(scan_id) / f"{name}.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in fixtures[name]), encoding="utf-8")
        if name in ("katana", "historical_probe"):
            scanner.set_stage(scan_id, name, "failed", "Tool stopped after producing partial artifact")
            return None
        return path

    monkeypatch.setattr(scanner, "run_tool", fake_tool)
    monkeypatch.setattr(scanner, "cdx_urls", lambda _scan_id, _root, _limit: [])
    monkeypatch.setattr(api_module.run_scan_task, "delay", lambda _id: None)
    headers = {"Authorization": "Bearer test-admin-token-at-least-20-characters"}
    with TestClient(app) as client:
        response = client.post("/api/projects", headers=headers, json={
            "name": "Example", "root_domain": "example.com",
            "allow_domains": ["example.com", "*.example.com"],
            "policy": {"allow_path_scan": True},
        })
        assert response.status_code == 201, response.text
        project_id = response.json()["id"]
        response = client.post(f"/api/projects/{project_id}/scans", headers=headers, json={"profile": "deep"})
        assert response.status_code == 202, response.text
        scan_id = response.json()["id"]
        scanner.run_scan(scan_id)
        report = client.get(f"/api/scans/{scan_id}/report", headers=headers).json()
        assert report["scan"]["state"] == "completed"
        assert report["counts"]["domain"] == 2
        assert report["counts"]["historical_url"] == 1
        assert report["counts"]["http.path_probe"] == 1
        assert report["counts"]["http.endpoint"] == 3
        assert report["counts"]["http.discovered_url"] == 1
        assert report["scan"]["coverage"]["katana"]["status"] == "partial"
        assert report["scan"]["coverage"]["historical_probe"]["status"] == "partial"
        scan_detail = client.get(f"/api/scans/{scan_id}", headers=headers).json()
        assert scan_detail["subdomain_count"] == 1
        page = client.get(f"/api/scans/{scan_id}/observations/page?kind=domain&exclude_asset=example.com&limit=1",
                          headers=headers)
        assert page.status_code == 200
        assert page.json()["total"] == 1
        assert page.json()["items"][0]["asset"] == "api.example.com"
        assert client.get(f"/api/scans/{scan_id}/observations/page?search=evil.test",
                          headers=headers).json()["total"] == 0
        assert report["scan"]["coverage"]["naabu"]["status"] == "skipped"
        assert report["scan"]["coverage"]["nmap"]["status"] == "skipped"
        assert commands["katana"][commands["katana"].index("-kf") + 1] == "all"
        assert "-or" in commands["katana"] and "-ob" in commands["katana"]
        assert "-mrs" in commands["katana"] and "-mdp" in commands["katana"]
        export = client.get(f"/api/scans/{scan_id}/export?format=jsonl", headers=headers).text
        assert "evil.test" not in export
        assert "secret" not in export
        assert "api.example.com" in export
        markdown_response = client.get(f"/api/scans/{scan_id}/report.md", headers=headers)
        report_md = markdown_response.text
        assert "https://api.example.com/v1/users" in report_md
        assert "Độ phủ chưa đầy đủ" in report_md
        assert markdown_response.headers["x-scan-id"] == scan_id
        assert f"example-{report['scan']['created_at'][:10]}-deep-{scan_id[:8]}.md" in markdown_response.headers["content-disposition"]
        pdf_response = client.get(f"/api/scans/{scan_id}/report.pdf", headers=headers)
        assert pdf_response.status_code == 200
        assert pdf_response.content.startswith(b"%PDF-")
        assert pdf_response.headers["x-scan-id"] == scan_id
        assert pdf_response.headers["content-disposition"].startswith("inline;")
        assert client.get(f"/api/scans/{scan_id}/report.pdf?download=true", headers=headers).headers[
            "content-disposition"].startswith("attachment;")
        assert (scanner.artifact_dir(scan_id) / "manifest.json").exists()
        edited = client.put(f"/api/projects/{project_id}", headers=headers, json={
            "name": "Example updated", "root_domain": "example.com", "allow_domains": ["example.com"],
        })
        assert edited.status_code == 200
        historical_report = client.get(f"/api/scans/{scan_id}/report", headers=headers).json()
        assert "*.example.com" in historical_report["project"]["allow_domains"]
        assert client.get(f"/api/scans/{scan_id}").status_code == 401
