import io
import json
from urllib.error import HTTPError

from app import scanner


def test_wayback_retries_rate_limit_without_losing_rows(monkeypatch, tmp_path):
    attempts = []
    pauses = []
    stages = []

    def fake_open(_request, timeout):
        attempts.append(timeout)
        if len(attempts) == 1:
            raise HTTPError("https://web.archive.org/cdx/search/cdx", 429,
                            "Too Many Requests", {"Retry-After": "1"}, None)
        return io.BytesIO(json.dumps([["timestamp", "original", "statuscode"],
                                       ["20200101", "https://api.example.com/", "200"]]).encode())

    monkeypatch.setattr(scanner, "urlopen", fake_open)
    monkeypatch.setattr(scanner.time, "sleep", pauses.append)
    monkeypatch.setattr(scanner, "artifact_dir", lambda _scan_id: tmp_path)
    monkeypatch.setattr(scanner, "set_stage", lambda *args: stages.append(args))
    monkeypatch.setattr(scanner, "check_cancel", lambda _scan_id: None)

    rows = scanner.cdx_urls("scan-1", "example.com", 20)
    assert rows == [{"timestamp": "20200101", "original": "https://api.example.com/", "statuscode": "200"}]
    assert attempts == [30, 30]
    assert pauses == [1]
    assert stages[0][2] == "running"
