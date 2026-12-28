from app import nuclei_presets, scanner
from app.schemas import Policy
from app.scope import Scope
from types import SimpleNamespace


def test_preset_selection_deduplicates_and_respects_capabilities(tmp_path, monkeypatch):
    files = {
        "tech.yaml": ("tech-probe", "tech", "http"),
        "both.yaml": ("both-probe", "exposure,misconfig", "http"),
        "oast.yaml": ("oast-probe", "exposure", "http"),
        "fuzz.yaml": ("fuzz-probe", "misconfig,fuzz", "http"),
        "dns.yaml": ("dns-probe", "dns", "dns"),
    }
    for name, (template_id, tags, protocol) in files.items():
        (tmp_path / name).write_text(
            f"id: {template_id}\ninfo:\n  name: {template_id}\n  severity: info\n  tags: {tags}\n{protocol}:\n  - name: test\n" +
            ("# {{interactsh-url}}\n" if name == "oast.yaml" else ""), encoding="utf-8")
    monkeypatch.setattr(nuclei_presets, "TEMPLATE_DIR", tmp_path)
    monkeypatch.setattr(nuclei_presets, "_CACHE", (0.0, None))
    policy = Policy(allow_nuclei=True, nuclei_presets=["technology", "exposure", "misconfiguration", "tls_dns"])
    chosen = nuclei_presets.select_templates(policy)
    assert {item["id"] for item in chosen["templates"]} == {"tech-probe", "both-probe", "dns-probe"}
    assert chosen["excluded"]["duplicate"] == 1
    assert chosen["excluded"]["advanced_disabled"] == 1
    assert chosen["excluded"]["blocked_tag"] == 1
    assert nuclei_presets.preview(policy, target_count=2)["template_count"] == 3
    assert Policy.model_validate({"allow_nuclei": True, "nuclei_template_ids": ["tech-probe"]}).nuclei_mode == "manual"


def test_nuclei_result_keeps_compact_evidence_and_scope(monkeypatch):
    captured = []
    def capture(*args, **kwargs):
        captured.append((args, kwargs))
        return True
    monkeypatch.setattr(scanner, "add_finding", capture)
    scope = Scope(SimpleNamespace(root_domain="example.com", allow_domains=["example.com", "*.example.com"],
                                  deny_domains=[], allow_ips=[], policy={}))
    row = {"matched-at": "https://app.example.com/login", "template-id": "test-id", "matcher-name": "word",
           "info": {"name": "Test signal", "severity": "medium", "tags": ["test"]},
           "extracted-results": ["short evidence"], "request": "very large raw request"}
    assert scanner.nuclei_result("scan", row, scope, "nuclei.jsonl")
    assert captured[0][0][2] == "Test signal"
    assert captured[0][0][7]["template_id"] == "test-id"
    assert "request" not in captured[0][0][7]
    assert not scanner.nuclei_result("scan", {**row, "matched-at": "https://evil.test"}, scope, "nuclei.jsonl")
