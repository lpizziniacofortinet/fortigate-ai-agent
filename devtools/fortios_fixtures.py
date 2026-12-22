"""
Records real FortiOS API responses from a lab FortiGate as sanitized test fixtures (Issue #8).

    python3 -m devtools.fortios_fixtures --label standalone

Only GET requests are sent: the ones FortiGateClient itself makes for its read methods. The
configuration backup is never requested. Text is replaced unless it is known to be harmless
(see `Sanitizer`), nothing is written if a known sensitive value survives, and the text that
was kept is printed so it can be reviewed before committing.
"""

import argparse
from datetime import date
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple
import warnings

import requests
import urllib3

from fortigate_client import FortiGateClient

FIXTURE_ROOT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "fortios"

READS = {
    "system_status": lambda c: c.get_system_status(),
    "system_resources": lambda c: c.get_system_resources(),
    "interfaces": lambda c: c.get_interfaces(),
    "interface_configs": lambda c: c.get_interface_configs(),
    "vpn_status": lambda c: c.get_vpn_status(),
    "routing_table": lambda c: c.get_routing_table(),
    "static_routes": lambda c: c.get_static_routes(),
    "logs_event": lambda c: c.get_system_logs("event", 5),
    "logs_traffic": lambda c: c.get_system_logs("traffic", 5),
    "logs_security": lambda c: c.get_system_logs("security", 5),
    "bgp_neighbors": lambda c: c.get_bgp_neighbors(),
    "ospf_neighbors": lambda c: c.get_ospf_neighbors(),
    "firewall_policies": lambda c: c.get_firewall_policies(),
    "sdwan_status": lambda c: c.get_sdwan_status(),
    "ha_status": lambda c: c.get_ha_status(),
    "vdom_list": lambda c: c.get_vdom_list(),
    "arp_table": lambda c: c.get_arp_table(),
    "dhcp_leases": lambda c: c.get_dhcp_leases(),
    "fortiguard_status": lambda c: c.get_fortiguard_status(),
    "quarantined_ips": lambda c: c.get_quarantined_ips(),
    "top_sessions": lambda c: c.get_top_sessions(5),
}


class SensitiveDataError(RuntimeError):
    """A value that must not be published is still present after sanitizing."""


class Sanitizer:
    """
    Replaces device data with stable placeholders: equal inputs always give equal outputs, so
    references between objects still match. Unknown text is replaced; numbers and booleans stay.
    """

    MAX_ITEMS = 25

    # Fields whose text is an enumeration, not something an administrator typed
    ENUM_FIELDS = {
        "status", "state", "mode", "type", "subtype", "action", "level", "allowaccess", "duplex", "proto",
        "protocol", "protocol_name", "utm-status", "logtraffic", "nat", "inspection-mode", "ip_version",
        "support_level", "db_status", "entitlement", "sync_status", "eventtype", "logdesc", "subsession_type",
        "admin_status", "http_method", "last_update_result_status", "last_update_method_status",
    }
    ENUM_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _/+-]{0,60}")
    # Parts of the response envelope that describe the request itself
    ENVELOPE_FIELDS = {"http_method", "path", "name", "action", "status", "version"}
    COMMON_VALUES = {
        "", "all", "any", "always", "none", "default", "root", "global", "enable", "disable", "up", "down",
        "all_default", "certificate-inspection", "deep-inspection", "no-inspection",
        "ALL", "ALL_TCP", "ALL_UDP", "ALL_ICMP", "HTTP", "HTTPS", "DNS", "SSH", "PING", "SMTP", "NTP", "BGP", "OSPF",
    }
    DEFAULT_INTERFACE = re.compile(r"(port|wan|lan|internal|dmz|mgmt|ha|ssl\.root|fortilink|modem|x|a|b)\d*")
    DATE_OR_TIME = re.compile(r"\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}")
    VERSION = re.compile(r"v?\d+(\.\d+){1,3}")
    SECRET_FIELD = re.compile(r"passw|secret|psk|token|(^|[-_])key($|[-_])|private", re.I)
    MAC = re.compile(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", re.I)
    ASN_FIELDS = {"remote_as", "local_as", "as", "asn"}
    LOCATION_FIELDS = {"latitude", "longitude", "lat", "lng", "lon"}
    IDENTITY_FIELD = re.compile(r"user|name|group|account|serial|devid|phone|imei|imsi", re.I)

    # Response dicts keyed by object name instead of field name: {path: depths below `results`}
    NAME_KEYED = {
        "/monitor/system/interface": {1},
        "/monitor/virtual-wan/health-check": {1, 2},
        "/monitor/virtual-wan/members": {1},
    }
    NAME_KEYED_FIELDS = {"checksum", "debugzone"}  # keyed by VDOM name
    FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,60}|\d+-(min|hour)")

    def __init__(self):
        self._map: Dict[Tuple[str, str], Any] = {}
        self._counts: Dict[str, int] = {}
        self.replaced: Set[str] = set()
        self.kept: Set[str] = set()
        self.kept_keys: Set[str] = set()

    def _placeholder(self, kind: str, original: str, make) -> Any:
        key = (kind, original)
        if key not in self._map:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            self._map[key] = make(self._counts[kind])
            self.replaced.add(original)
        return self._map[key]

    def _keep(self, value: str) -> str:
        if value:
            self.kept.add(value)
        return value

    def _address(self, token: str, is_mask: bool) -> Optional[str]:
        """Replaces one IP address; returns None if the token is not one."""
        try:
            ip = ipaddress.ip_address(token)
        except ValueError:
            return None
        if ip.is_unspecified or ip.is_loopback or token == "255.255.255.255":
            return token
        if ip.version == 4:
            inverted = int(ip) ^ 0xFFFFFFFF
            if is_mask and inverted & (inverted + 1) == 0:
                return token
            return self._placeholder("ipv4", token, lambda n: str(ipaddress.ip_address("198.18.0.0") + n))
        return self._placeholder("ipv6", token, lambda n: str(ipaddress.ip_address("2001:db8::") + n))

    def _addresses(self, value: str) -> Optional[str]:
        """Handles '1.2.3.4', '1.2.3.4/24', '1.2.3.4 255.255.255.0' and '1.2.3.4-1.2.3.9'."""
        parts = re.split(r"([\s/-])", value)
        out: List[str] = []
        found = False
        for i, part in enumerate(parts):
            if i % 2:
                out.append(part)
                continue
            mask_position = i > 0 and parts[i - 1] != "-"
            address = self._address(part, mask_position)
            if address is not None:
                found = True
                out.append(address)
            elif mask_position and part.isdigit():
                out.append(part)
            else:
                return None
        return "".join(out) if found else None

    def text(self, value: str, field: str = "", envelope: bool = False) -> str:
        if self.SECRET_FIELD.search(field):
            if value:
                self.replaced.add(value)
            return "REDACTED" if value else ""
        if value in self.COMMON_VALUES or self.DEFAULT_INTERFACE.fullmatch(value):
            return self._keep(value)
        if self.MAC.fullmatch(value):
            return self._placeholder("mac", value, lambda n: f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}")
        # FortiOS versions look like short IPs only when they have four parts
        if envelope and field == "version" and self.VERSION.fullmatch(value):
            return self._keep(value)
        addresses = self._addresses(value)
        if addresses is not None:
            return addresses
        if field in ("date", "time") and self.DATE_OR_TIME.fullmatch(value):
            return self._keep(value)
        if envelope and field in self.ENVELOPE_FIELDS and self.ENUM_VALUE.fullmatch(value):
            return self._keep(value)
        if not envelope and field in self.ENUM_FIELDS and self.ENUM_VALUE.fullmatch(value):
            return self._keep(value)
        return self._placeholder("text", value, lambda n: f"text-{n}")

    def body(self, path: str, body: Any) -> Any:
        if not isinstance(body, dict):
            return self._value(path, body, "", 0)
        return {
            self._key(k, False): self._value(path, v, k, 0) if k == "results"
            else self.text(v, k, envelope=True) if isinstance(v, str)
            else self._value(path, v, k, 99)
            for k, v in body.items()
        }

    def _key(self, key: str, is_name: bool) -> str:
        if is_name or not self.FIELD_NAME.fullmatch(key):
            return self.text(key)
        self.kept_keys.add(key)
        return key

    def _value(self, path: str, value: Any, field: str, depth: int) -> Any:
        if isinstance(value, str):
            return self.text(value, field)
        if isinstance(value, dict):
            named = depth + 1 in self.NAME_KEYED.get(path, ()) or field in self.NAME_KEYED_FIELDS
            return {self._key(k, named): self._value(path, v, "" if named else k, depth + 1) for k, v in value.items()}
        if isinstance(value, list):
            limit = self.MAX_ITEMS if any(isinstance(v, dict) for v in value) else 5
            return [self._value(path, v, field, depth) for v in value[:limit]]
        if field in self.ASN_FIELDS and isinstance(value, int) and value:
            return self._placeholder("asn", str(value), lambda n: 64511 + n)
        if (self.SECRET_FIELD.search(field) or field in self.LOCATION_FIELDS) and isinstance(value, (int, float)) and not isinstance(value, bool):
            return 0
        return value

    LOG_FIELD = re.compile(r'([\w-]+)=(?:"([^"]*)"|(\S*))')

    def log_text(self, text: str) -> str:
        """Sanitizes `key=value key="value"` log lines, keeping their layout; anything else is dropped."""
        lines = []
        for line in text.splitlines()[:self.MAX_ITEMS]:
            fields = []
            for match in self.LOG_FIELD.finditer(line):
                key, quoted, plain = match.groups()
                value = quoted if quoted is not None else plain
                harmless_number = value.isdigit() and not self.IDENTITY_FIELD.search(key) and key not in self.ASN_FIELDS
                clean = value if harmless_number else self.text(value, key)
                fields.append(f'{key}="{clean}"' if quoted is not None else f"{key}={clean}")
            if fields:
                lines.append(" ".join(fields))
        return "\n".join(lines) + ("\n" if lines else "")

    def check(self, output: str, always_forbidden: Set[str]) -> None:
        """Raises if a replaced value is still present. Plain dictionary words cannot be told apart, so they are skipped."""
        suspects = {v for v in self.replaced if len(v) >= 5 and re.search(r"[^A-Za-z]", v)} | always_forbidden
        placeholders = {str(v) for v in self._map.values()}
        leaked = [
            # A name kept as a dict key but replaced elsewhere is an unlisted NAME_KEYED response
            v for v in suspects - placeholders - self.kept
            if v and re.search(rf"(?<![\w.]){re.escape(json.dumps(v)[1:-1])}(?![\w.])", output)
        ]
        if leaked:
            raise SensitiveDataError(
                f"{len(leaked)} value(s) survived sanitizing, nothing was written. "
                "Please report which response field they came from; do not share the values themselves."
            )


class RecordingClient(FortiGateClient):
    """Captures each GET the client makes, once and without retries."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **{**kwargs, "enable_write_actions": False, "mock": False})
        self.exchanges: Dict[str, Dict[str, Any]] = {}

    def _fetch(self, path: str, params: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if path not in self.exchanges:
            verify = self._resolve_ssl_verify()
            with warnings.catch_warnings():
                if verify is False:
                    warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                try:
                    response = requests.get(
                        f"{self.base_url}{path}", headers=self.headers, params={"vdom": self.vdom, **(params or {})},
                        verify=verify, timeout=30, allow_redirects=False,
                    )
                except requests.exceptions.SSLError as e:
                    self._raise_tls_error(path, e)
            exchange: Dict[str, Any] = {"path": path, "params": params or {}, "http_status": response.status_code}
            try:
                exchange["json"] = response.json()
            except ValueError:
                exchange["text"] = response.text
            self.exchanges[path] = exchange
        return self.exchanges[path]

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return _answer(self._fetch(path, params), raw=False)

    def _get_raw(self, path: str, params: Optional[Dict[str, Any]] = None) -> str:
        return _answer(self._fetch(path, params), raw=True)


def _answer(exchange: Dict[str, Any], raw: bool) -> Any:
    """Turns a recorded exchange into what FortiGateClient._get/_get_raw would return or raise."""
    if exchange["http_status"] != 200:
        raise ConnectionError(f"HTTP {exchange['http_status']} for {exchange['path']}")
    if raw:
        return exchange["text"] if "text" in exchange else json.dumps(exchange["json"])
    if "json" not in exchange:
        raise ConnectionError(f"Response for {exchange['path']} is not JSON")
    return exchange["json"]


class ReplayClient(FortiGateClient):
    """Answers read requests from a recorded fixture directory. It cannot reach a network."""

    def __init__(self, directory: Path):
        super().__init__("192.0.2.1", "replay-token")
        self.directory = Path(directory)
        self.manifest = json.loads((self.directory / "manifest.json").read_text(encoding="utf-8"))
        self.exchanges = {}
        for file in sorted(self.directory.glob("*.json")):
            if file.name != "manifest.json":
                exchange = json.loads(file.read_text(encoding="utf-8"))
                self.exchanges[exchange["path"]] = exchange

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return _answer(self._recorded(path), raw=False)

    def _get_raw(self, path: str, params: Optional[Dict[str, Any]] = None) -> str:
        return _answer(self._recorded(path), raw=True)

    def _recorded(self, path: str) -> Dict[str, Any]:
        if path not in self.exchanges:
            raise LookupError(f"{path} was not recorded in {self.directory.name}; record this fixture again")
        # A fresh copy: the client may modify responses
        return json.loads(json.dumps(self.exchanges[path]))

    def _put(self, *args, **kwargs):
        raise PermissionError("ReplayClient is read-only")

    _post = _put


def record(client: RecordingClient, label: str, root: Path = FIXTURE_ROOT) -> Tuple[Path, Sanitizer, Dict[str, int]]:
    """Runs every read method, then writes the sanitized exchanges. Returns (directory, sanitizer, HTTP status by path)."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", label):
        raise ValueError("Label may only contain lowercase letters, digits and '-'. It is published with the fixture.")
    for read in READS.values():
        try:
            read(client)
        except ConnectionError as e:
            if not client.exchanges:
                raise ConnectionError("The FortiGate could not be reached; nothing was recorded.") from e
    statuses = {path: x["http_status"] for path, x in client.exchanges.items()}
    if 200 not in statuses.values():
        raise ConnectionError(f"No request succeeded (HTTP {sorted(set(statuses.values()))}); nothing was recorded.")

    sanitizer = Sanitizer()
    envelope = next((x["json"] for x in client.exchanges.values() if isinstance(x.get("json"), dict) and x["json"].get("version")), {})
    version = str(envelope.get("version", ""))
    if not Sanitizer.VERSION.fullmatch(version):
        version = "unknown"

    files: Dict[str, str] = {}
    for path, exchange in client.exchanges.items():
        clean = {k: exchange[k] for k in ("path", "params", "http_status")}
        if "json" in exchange:
            clean["json"] = sanitizer.body(path, exchange["json"])
        else:
            clean["text"] = sanitizer.log_text(exchange["text"]) if exchange["http_status"] == 200 else ""
        files[re.sub(r"[^a-z0-9-]+", "_", path.strip("/")) + ".json"] = json.dumps(clean, indent=2, sort_keys=True) + "\n"

    forbidden = {client.host, client.token, str(envelope.get("serial", ""))}
    if client.vdom != "root":
        forbidden.add(client.vdom)
    sanitizer.check("\n".join(files.values()), forbidden)

    directory = root / f"{version}-{label}"
    if directory.exists():
        raise FileExistsError(f"{directory} already exists. Delete it first, or use another label.")
    directory.mkdir(parents=True)
    manifest = {"fortios_version": version, "build": envelope.get("build"), "label": label,
                "recorded": date.today().isoformat(), "expected_unknown": []}
    files["manifest.json"] = json.dumps(manifest, indent=2) + "\n"
    for name, content in files.items():
        (directory / name).write_text(content, encoding="utf-8")
    return directory, sanitizer, statuses


def main() -> int:
    parser = argparse.ArgumentParser(description="Record sanitized FortiOS API fixtures from a LAB FortiGate.")
    parser.add_argument("--label", required=True, help="Published name of the setup, e.g. standalone, ha-pair, multi-vdom")
    args = parser.parse_args()

    from config import Config
    if not (Config.FORTIGATE_IP and Config.FORTIGATE_TOKEN):
        print("Set FORTIGATE_IP and FORTIGATE_TOKEN in .env first. A read-only API profile is enough.", file=sys.stderr)
        return 1
    client = RecordingClient(
        Config.FORTIGATE_IP, Config.FORTIGATE_TOKEN, port=Config.FORTIGATE_PORT, use_ssl=Config.USE_SSL,
        verify_ssl=Config.VERIFY_SSL, vdom=Config.FORTIGATE_VDOM, ca_bundle=Config.CA_BUNDLE,
    )
    try:
        directory, sanitizer, statuses = record(client, args.label)
    except (ConnectionError, OSError, RuntimeError, ValueError) as e:
        print(f"Recording failed: {client._sanitize_error_text(str(e))}", file=sys.stderr)
        return 1

    print(f"Recorded {len(statuses)} responses in {directory}\n")
    for path, status in statuses.items():
        if status != 200:
            print(f"  HTTP {status}  {path}")
    print("\nThis text was kept as is. Check that none of it identifies your lab before you commit:\n")
    print("  " + ", ".join(sorted(sanitizer.kept)))
    print("\nThese field names were kept as well. A name you chose yourself does not belong here:\n")
    print("  " + ", ".join(sorted(sanitizer.kept_keys)))
    print("\nNext: python3 -m pytest tests/test_recorded_fixtures.py -v")
    return 0


if __name__ == "__main__":
    sys.exit(main())
