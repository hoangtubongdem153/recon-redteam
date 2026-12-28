from types import SimpleNamespace

from app import scanner


def test_tool_failure_reads_stdout_when_stderr_is_empty(monkeypatch, tmp_path):
    stages = []

    def fake_popen(_argv, stdout, stderr, shell):
        assert shell is False
        stdout.write(b'invalid value for flag -kf\n')
        return SimpleNamespace(poll=lambda: 2, returncode=2)

    monkeypatch.setattr(scanner, "artifact_dir", lambda _scan_id: tmp_path)
    monkeypatch.setattr(scanner.shutil, "which", lambda _tool: "/usr/local/bin/tool")
    monkeypatch.setattr(scanner.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(scanner, "set_stage", lambda *args: stages.append(args))
    monkeypatch.setattr(scanner, "record_command", lambda *args: None)

    assert scanner.run_tool("scan-1", "katana", ["katana", "-kf", "bad"]) is None
    assert stages[-1][2] == "failed"
    assert "invalid value for flag -kf" in stages[-1][3]
