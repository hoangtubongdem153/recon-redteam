import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid domain") from exc
    if not DOMAIN_RE.fullmatch(value):
        raise ValueError("Invalid domain")
    return value


def valid_pattern(value: str) -> str:
    value = value.strip().lower()
    wildcard = value.startswith("*.")
    domain = normalize_domain(value[2:] if wildcard else value)
    return f"*.{domain}" if wildcard else domain


def matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host.endswith("." + suffix)
    return host == pattern


class Scope:
    def __init__(self, project):
        self.allow = [valid_pattern(x) for x in project.allow_domains]
        self.deny = [valid_pattern(x) for x in project.deny_domains]
        self.networks = [ipaddress.ip_network(x, strict=False) for x in project.allow_ips]
        self.excluded_paths = project.policy.get("excluded_path_prefixes", [])

    def host_allowed(self, host: str) -> bool:
        try:
            host = normalize_domain(host)
        except ValueError:
            return False
        return any(matches(host, p) for p in self.allow) and not any(matches(host, p) for p in self.deny)

    def ip_allowed(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return address.is_global and any(address in net for net in self.networks)

    def url_allowed(self, value: str) -> bool:
        try:
            parsed = urlsplit(value)
            host = parsed.hostname or ""
            if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
                return False
            if parsed.port is not None and not 1 <= parsed.port <= 65535:
                return False
            path = parsed.path.lower()
            if any(path.startswith(p.lower()) for p in self.excluded_paths):
                return False
            return self.host_allowed(host) or self.ip_allowed(host)
        except ValueError:
            return False


def safe_url(value: str) -> str:
    """Strip historical query values and fragments before probing or exporting."""
    parsed = urlsplit(value)
    names = sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    query = urlencode([(name, "") for name in names])
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", query, ""))
