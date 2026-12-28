from types import SimpleNamespace

from app.scope import Scope, safe_url


def test_scope_rejects_substring_matches_and_private_ips():
    project = SimpleNamespace(
        allow_domains=["example.com", "*.example.com"],
        deny_domains=["excluded.example.com"],
        allow_ips=["8.8.8.8/32"],
        policy={"excluded_path_prefixes": ["/logout"]},
    )
    scope = Scope(project)
    assert scope.host_allowed("api.example.com")
    assert not scope.host_allowed("example.com.attacker.test")
    assert not scope.host_allowed("excluded.example.com")
    assert not scope.ip_allowed("127.0.0.1")
    assert not scope.url_allowed("https://api.example.com/logout")
    assert not scope.url_allowed("https://example.com.attacker.test/")
    assert scope.url_allowed("https://api.example.com/v1/users")


def test_historical_url_export_removes_values():
    assert safe_url("https://api.example.com/v1/users?token=secret&id=42#fragment") == \
        "https://api.example.com/v1/users?id=&token="

