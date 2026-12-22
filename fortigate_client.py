import json
import os
import re
import time
import logging
import warnings
from urllib.parse import quote
import requests
import urllib3
from datetime import datetime
from typing import Dict, Any, List, Optional
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

logger = logging.getLogger("FortiGateClient")


class TLSVerificationError(RuntimeError):
    """Raised when HTTPS TLS certificate verification fails against the FortiGate."""
    pass


class WriteOutcomeUnknownError(ConnectionError):
    """
    A write request may have reached the FortiGate, but no usable answer came back.
    The change may or may not be active: read the state back before doing anything else,
    and never repeat the request blindly.
    """


class BackupRequiredError(RuntimeError):
    """
    Raised when pre-change configuration backup is enabled (fail-closed)
    and the backup fails or its resulting artifact cannot be verified.
    """
    def __init__(self, blocked_action: str, reason: str, backup_path: Optional[str] = None):
        self.blocked_action = blocked_action
        self.reason = reason
        self.backup_path = backup_path
        super().__init__(
            f"Write action '{blocked_action}' aborted: pre-change configuration backup failed ({reason}). "
            "No changes were sent to the FortiGate. Set BACKUP_BEFORE_WRITE=False only if you explicitly intend to bypass pre-change backups."
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": "blocked",
            "error": "backup_required",
            "blocked_action": self.blocked_action,
            "reason": self.reason,
            "backup_path": self.backup_path,
            "message": str(self),
        }


class FortiGateClient:
    """
    A client for interacting with the FortiOS REST API.
    Supports real connection to FortiGate as well as a high-fidelity Mock Mode
    for development and offline testing.
    """
    def __init__(
        self,
        host: str,
        token: str,
        port: int = 443,
        use_ssl: bool = True,
        verify_ssl: bool = True,
        vdom: str = "root",
        ca_bundle: str = "",
        enable_write_actions: bool = False,
        dry_run: bool = False,
        backup_before_write: bool = True,
        mock: bool = False
    ):
        self.host = host.strip()
        self.token = token.strip()
        self.port = port
        self.use_ssl = use_ssl
        self.verify_ssl = verify_ssl
        self.vdom = vdom.strip() if vdom else "root"
        self.ca_bundle = ca_bundle.strip() if ca_bundle else ""
        self.enable_write_actions = enable_write_actions
        self.dry_run = dry_run
        self.backup_before_write = backup_before_write
        self.mock = mock

        if not self.mock and self.use_ssl and not self.ca_bundle and not self.verify_ssl:
            msg = (
                f"INSECURE TLS WARNING: Certificate verification is disabled for FortiGate {self.host}:{self.port}. "
                "API credentials and management traffic may be vulnerable to interception. "
                "Configure CA_BUNDLE (--ca-bundle) for private PKI instead of disabling verification."
            )
            logger.warning(msg)
            warnings.warn(msg, UserWarning, stacklevel=2)

        # Set up base URL
        protocol = "https" if use_ssl else "http"
        self.base_url = f"{protocol}://{self.host}:{self.port}/api/v2"

        # Set up headers
        self.headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json"
        }

    def _resolve_ssl_verify(self):
        """Returns the requests `verify` argument (CA bundle path or boolean)."""
        if self.use_ssl and self.ca_bundle:
            if not os.path.isfile(self.ca_bundle):
                raise TLSVerificationError(
                    f"Configured CA bundle file does not exist or is not readable: '{self.ca_bundle}'."
                )
            return self.ca_bundle
        return self.verify_ssl

    def _raise_tls_error(self, url: str, exc: requests.exceptions.SSLError) -> None:
        logger.error(f"TLS certificate verification failed for {url}: {exc}")
        raise TLSVerificationError(
            f"TLS certificate verification failed for FortiGate at {self.host}:{self.port} ({exc}). "
            "Provide a trusted CA certificate with CA_BUNDLE / --ca-bundle for private PKI, "
            "or explicitly opt out for lab troubleshooting with VERIFY_SSL=False / --insecure."
        ) from exc

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=4),
        retry=retry_if_exception_type((requests.exceptions.RequestException, ConnectionError)),
        reraise=True
    )
    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Helper to send GET requests to the FortiGate API with automatic retry."""
        if self.mock:
            raise NotImplementedError("Direct REST API call not supported in mock mode.")

        url = f"{self.base_url}{path}"
        
        # Ensure vdom is added to the parameters if defined
        req_params = params.copy() if params else {}
        if self.vdom and "vdom" not in req_params:
            req_params["vdom"] = self.vdom

        # Determine SSL verification path (CA Bundle or boolean)
        verify_path = self._resolve_ssl_verify()

        try:
            logger.info(f"Sending GET request to {url} (params: {req_params}, verify: {verify_path})")
            with warnings.catch_warnings():
                if verify_path is False:
                    warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                response = requests.get(
                    url,
                    headers=self.headers,
                    params=req_params,
                    verify=verify_path,
                    timeout=10
                )
            # Explicitly check for rate limiting (HTTP 429) to trigger retry
            if response.status_code == 429:
                logger.warning("API rate limit hit (429). Retrying...")
                response.raise_for_status()
                
            response.raise_for_status()
            return response.json()
        except requests.exceptions.SSLError as e:
            self._raise_tls_error(url, e)
        except requests.exceptions.RequestException as e:
            logger.error(f"Error calling endpoint {url}: {e}")
            raise ConnectionError(f"Failed to communicate with FortiGate at {self.host}: {e}")

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=4),
        retry=retry_if_exception_type((requests.exceptions.RequestException, ConnectionError)),
        reraise=True
    )
    def _get_raw(self, path: str, params: Optional[Dict[str, Any]] = None) -> str:
        """Helper to send GET requests to non-JSON FortiOS endpoints (e.g., config backup)."""
        if self.mock:
            raise NotImplementedError("Direct REST API call not supported in mock mode.")

        url = f"{self.base_url}{path}"
        req_params = params.copy() if params else {}
        if self.vdom and "vdom" not in req_params:
            req_params["vdom"] = self.vdom

        verify_path = self._resolve_ssl_verify()
        raw_headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "*/*"
        }

        try:
            logger.info(f"Sending raw GET request to {url} (params: {req_params}, verify: {verify_path})")
            with warnings.catch_warnings():
                if verify_path is False:
                    warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                response = requests.get(
                    url,
                    headers=raw_headers,
                    params=req_params,
                    verify=verify_path,
                    timeout=30
                )
            if response.status_code == 429:
                logger.warning("API rate limit hit (429). Retrying...")
                response.raise_for_status()

            response.raise_for_status()
            return response.text
        except requests.exceptions.SSLError as e:
            self._raise_tls_error(url, e)
        except requests.exceptions.RequestException as e:
            logger.error(f"Error calling raw endpoint {url}: {e}")
            raise ConnectionError(f"Failed to retrieve raw data from FortiGate at {self.host}: {e}")

    _WRITE_RATE_LIMIT_ATTEMPTS = 3

    def _put(self, path: str, json_data: Dict[str, Any], params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Sends one PUT request. See _send_write for its failure semantics."""
        return self._send_write(requests.put, "PUT", path, json_data, params)

    def _post(self, path: str, json_data: Dict[str, Any], params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Sends one POST request. See _send_write for its failure semantics."""
        return self._send_write(requests.post, "POST", path, json_data, params)

    def _send_write(
        self, send, method: str, path: str, json_data: Dict[str, Any], params: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Sends a write request without ever repeating one that FortiOS may have processed.

        - HTTP 429: rejected before processing, so it is retried (bounded).
        - Could not connect, or HTTP 4xx: definitely not applied -> ConnectionError.
        - Timeout, reset, HTTP 5xx or unreadable answer: may be applied -> WriteOutcomeUnknownError.
        """
        if not self.enable_write_actions:
            raise PermissionError(
                "Write/Mitigation actions are currently disabled. Enable ENABLE_WRITE_ACTIONS in your config to proceed."
            )
        if self.mock:
            raise NotImplementedError("Direct REST API call not supported in mock mode.")

        url = f"{self.base_url}{path}"
        req_params = params.copy() if params else {}
        if self.vdom and "vdom" not in req_params:
            req_params["vdom"] = self.vdom
        verify_path = self._resolve_ssl_verify()

        for attempt in range(1, self._WRITE_RATE_LIMIT_ATTEMPTS + 1):
            logger.info(f"Sending {method} request to {url} (params: {req_params}, verify: {verify_path})")
            try:
                with warnings.catch_warnings():
                    if verify_path is False:
                        warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                    response = send(
                        url,
                        headers=self.headers,
                        params=req_params,
                        json=json_data,
                        verify=verify_path,
                        timeout=10,
                        # A redirect could replay the request against another URL
                        allow_redirects=False,
                    )
            except requests.exceptions.SSLError as e:
                if "CERTIFICATE_VERIFY_FAILED" in str(e):
                    self._raise_tls_error(url, e)
                # The TLS session may also have dropped after the request was sent
                raise WriteOutcomeUnknownError(
                    f"TLS connection failed during {method} {path}; it may have been applied: {self._sanitize_error_text(str(e))}"
                ) from e
            except requests.exceptions.RequestException as e:
                detail = self._sanitize_error_text(str(e))
                if self._failed_before_sending(e):
                    raise ConnectionError(
                        f"Could not connect to FortiGate at {self.host}; {method} {path} was not sent: {detail}"
                    ) from e
                raise WriteOutcomeUnknownError(
                    f"No answer to {method} {path} from FortiGate at {self.host}; it may have been applied: {detail}"
                ) from e

            if response.status_code != 429 or attempt == self._WRITE_RATE_LIMIT_ATTEMPTS:
                break
            logger.warning("API rate limit hit (429); the write was not processed. Retrying...")
            time.sleep(min(2 ** (attempt - 1), 4))

        code = response.status_code
        if code >= 500:
            raise WriteOutcomeUnknownError(
                f"FortiGate answered HTTP {code} to {method} {path}; it may have been applied "
                f"({self._sanitize_error_text(response.text)[:200]})"
            )
        if code >= 300:
            raise ConnectionError(
                f"FortiGate rejected {method} {path} with HTTP {code}; it was not applied "
                f"({self._sanitize_error_text(response.text)[:200]})"
            )
        try:
            body = response.json()
        except ValueError as e:
            raise WriteOutcomeUnknownError(f"Unreadable HTTP {code} answer to {method} {path}; it may have been applied.") from e
        if not isinstance(body, dict):
            raise WriteOutcomeUnknownError(f"Unexpected HTTP {code} answer to {method} {path}; it may have been applied.")
        if body.get("status") == "error":
            raise ConnectionError(f"FortiGate rejected {method} {path}: {self._sanitize_error_text(str(body))[:200]}")
        return body

    @staticmethod
    def _failed_before_sending(exc: requests.exceptions.RequestException) -> bool:
        """True only if no connection was established, so FortiOS cannot have received the request."""
        if isinstance(exc, requests.exceptions.ConnectTimeout):
            return True
        reason = getattr(exc.args[0], "reason", None) if exc.args else None
        return isinstance(reason, urllib3.exceptions.NewConnectionError)

    def get_system_status(self) -> Dict[str, Any]:
        """Retrieves system status including hostname, version, serial number, and uptime."""
        if self.mock:
            return {
                "status": "success",
                "vdom": "root",
                "results": {
                    "hostname": "FG-HQ-Primary",
                    "serial": "FGT60E3G18012345",
                    "version": "v7.4.2",
                    "build": 2555,
                    "branch": 2555,
                    "os": "FortiOS",
                    "uptime": 104523,  # seconds (approx 1.2 days)
                    "ha_mode": "active-passive",
                    "ha_role": "master",
                    "operation_mode": "nat",
                    "vdom_enabled": False,
                    "license": {
                        "status": "valid",
                        "expires": "2027-12-31"
                    }
                }
            }

        try:
            # We first try monitor/system/status
            resp = self._get("/monitor/system/status")
            if isinstance(resp, dict) and isinstance(resp.get("results"), dict):
                res_dict = resp["results"]
                if "version" not in res_dict and "version" in resp:
                    res_dict["version"] = resp["version"]
                if "serial" not in res_dict and "serial" in resp:
                    res_dict["serial"] = resp["serial"]
                if "build" not in res_dict and "build" in resp:
                    res_dict["build"] = resp["build"]
            return resp
        except Exception as e:
            logger.warning(f"Could not retrieve monitor/system/status, trying cmdb fallback: {e}")
            # Fallback to cmdb global config to extract details
            try:
                global_cfg = self._get("/cmdb/system/global")
                return {
                    "status": "success",
                    "results": global_cfg.get("results", {})
                }
            except Exception as inner_e:
                raise ConnectionError(f"Could not retrieve system status: {inner_e}")

    def get_system_resources(self) -> Dict[str, Any]:
        """Retrieves CPU, Memory, and Session resources usage."""
        if self.mock:
            return {
                "status": "success",
                "results": {
                    "cpu": 12.5,
                    "memory": 45.8,
                    "session": 245,
                    "max_session": 100000,
                    "disk": 22.1,
                    "set_mem": 8192,
                    "set_cpu": 4
                }
            }

        try:
            return self._get("/monitor/system/resource/usage")
        except Exception as e:
            logger.warning(f"Failed to fetch resource usage directly: {e}")
            # Try alternate endpoint
            return self._get("/monitor/system/resource")

    def get_interfaces(self) -> Dict[str, Any]:
        """Retrieves statistics and status for all interfaces."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {
                        "name": "port1",
                        "status": "up",
                        "ip": "198.51.100.2/24",
                        "speed": 1000,
                        "duplex": "full",
                        "rx_bytes": 5798205432,
                        "tx_bytes": 12984210492,
                        "rx_packets": 4820392,
                        "tx_packets": 9284021,
                        "description": "WAN 1 Connection (ISP-A)"
                    },
                    {
                        "name": "port2",
                        "status": "down",
                        "ip": "0.0.0.0/0",
                        "speed": 0,
                        "duplex": "unknown",
                        "rx_bytes": 0,
                        "tx_bytes": 0,
                        "rx_packets": 0,
                        "tx_packets": 0,
                        "description": "WAN 2 Backup (ISP-B) - LINK DOWN"
                    },
                    {
                        "name": "port3",
                        "status": "up",
                        "ip": "192.168.1.1/24",
                        "speed": 1000,
                        "duplex": "full",
                        "rx_bytes": 86102938102,
                        "tx_bytes": 49201982039,
                        "rx_packets": 64820310,
                        "tx_packets": 32840921,
                        "description": "Corporate LAN Switch"
                    },
                    {
                        "name": "dmz",
                        "status": "up",
                        "ip": "10.0.1.1/24",
                        "speed": 100,
                        "duplex": "full",
                        "rx_bytes": 128948201,
                        "tx_bytes": 209849201,
                        "rx_packets": 89201,
                        "tx_packets": 142019,
                        "description": "DMZ Servers Zone"
                    }
                ]
            }

        # Aggregates and VLANs are only listed on request; tunnels and loopbacks never are
        return self._get("/monitor/system/interface", params={"include_vlan": "true", "include_aggregate": "true"})

    def get_interface_config(self, interface_name: str) -> Dict[str, Any]:
        """Retrieves CMDB administrative configuration for a specific network interface."""
        encoded_intf = self._validate_path_segment(interface_name, "interface_name")
        clean_intf = interface_name.strip()
        if self.mock:
            mock_intfs = self.get_interfaces().get("results", [])
            matched = [
                {
                    "name": i["name"],
                    "vdom": self.vdom,
                    "status": i.get("status", "up"),
                    "ip": i.get("ip", "0.0.0.0/0"),
                    "allowaccess": "ping https ssh",
                }
                for i in mock_intfs
                if isinstance(i, dict) and str(i.get("name", "")).lower() == clean_intf.lower()
            ]
            return {"status": "success", "vdom": self.vdom, "results": matched}

        return self._get(f"/cmdb/system/interface/{encoded_intf}")

    def get_interface_configs(self) -> Dict[str, Any]:
        """
        Retrieves CMDB configuration for all interfaces. Unlike /monitor/system/interface,
        this includes `allowaccess` (enabled management protocols).
        """
        if self.mock:
            return {
                "status": "success",
                "vdom": self.vdom,
                "results": [
                    {"name": i["name"], "vdom": self.vdom, "status": i.get("status", "up"), "allowaccess": "ping https ssh"}
                    for i in self.get_interfaces()["results"]
                ],
            }

        return self._get("/cmdb/system/interface")

    def get_vpn_status(self) -> Dict[str, Any]:
        """Retrieves VPN tunnel status including IPsec and SSL-VPN details."""
        if self.mock:
            return {
                "status": "success",
                "results": {
                    "ipsec": [
                        {
                            "name": "AWS-Transit",
                            "status": "up",
                            "phase1": "up",
                            "phase2": "up",
                            "remote_gw": "203.0.113.10",
                            "rx_bytes": 45092031,
                            "tx_bytes": 87109204,
                            "incoming_selector": "0.0.0.0/0",
                            "outgoing_selector": "0.0.0.0/0",
                            "duration": 43200
                        },
                        {
                            "name": "Branch-2-VPN",
                            "status": "down",
                            "phase1": "down",
                            "phase2": "down",
                            "remote_gw": "198.51.100.50",
                            "rx_bytes": 0,
                            "tx_bytes": 0,
                            "incoming_selector": "192.168.1.0/24",
                            "outgoing_selector": "192.168.2.0/24",
                            "duration": 0
                        }
                    ],
                    "ssl_vpn": {
                        "active_sessions_count": 3,
                        "sessions": [
                            {
                                "user": "jdoe",
                                "ip": "198.51.100.82",
                                "tunnel_ip": "10.212.134.10",
                                "duration": 7200,
                                "bytes_sent": 1048576,
                                "bytes_received": 2097152
                            },
                            {
                                "user": "asmith",
                                "ip": "198.51.100.95",
                                "tunnel_ip": "10.212.134.11",
                                "duration": 3600,
                                "bytes_sent": 512000,
                                "bytes_received": 1024000
                            },
                            {
                                "user": "admin_test",
                                "ip": "127.0.0.1",
                                "tunnel_ip": "10.212.134.12",
                                "duration": 1500,
                                "bytes_sent": 25600,
                                "bytes_received": 51200
                            }
                        ]
                    }
                }
            }

        vpn_data = {"ipsec": [], "ssl_vpn": {}}

        # Fetch IPsec details
        try:
            ipsec_resp = self._get("/monitor/vpn/ipsec")
            vpn_data["ipsec"] = ipsec_resp.get("results", [])
        except Exception as e:
            logger.warning(f"Could not retrieve IPsec VPN status: {e}")
            vpn_data["ipsec_error"] = str(e)

        # Fetch SSL VPN details
        try:
            ssl_resp = self._get("/monitor/vpn/ssl")
            # The structure for SSL can be under 'results' or direct sessions list.
            results = ssl_resp.get("results", {})
            if isinstance(results, list):
                vpn_data["ssl_vpn"] = {
                    "active_sessions_count": len(results),
                    "sessions": results
                }
            else:
                vpn_data["ssl_vpn"] = results
        except Exception as e:
            logger.warning(f"Could not retrieve SSL VPN status: {e}")
            vpn_data["ssl_vpn_error"] = str(e)

        return {
            "status": "success",
            "results": vpn_data
        }

    def get_routing_table(self) -> Dict[str, Any]:
        """Retrieves the active routing table (IPv4 routing table)."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {
                        "destination": "0.0.0.0/0",
                        "gateway": "198.51.100.1",
                        "interface": "port1",
                        "distance": 10,
                        "metric": 0,
                        "type": "static",
                        "active": True
                    },
                    {
                        "destination": "192.168.1.0/24",
                        "gateway": "0.0.0.0",
                        "interface": "port3",
                        "distance": 0,
                        "metric": 0,
                        "type": "connected",
                        "active": True
                    },
                    {
                        "destination": "10.0.1.0/24",
                        "gateway": "0.0.0.0",
                        "interface": "dmz",
                        "distance": 0,
                        "metric": 0,
                        "type": "connected",
                        "active": True
                    },
                    {
                        "destination": "10.50.0.0/16",
                        "gateway": "198.51.100.254",
                        "interface": "port1",
                        "distance": 10,
                        "metric": 0,
                        "type": "static",
                        "active": True
                    },
                    {
                        "destination": "172.16.0.0/12",
                        "gateway": "0.0.0.0",
                        "interface": "AWS-Transit",
                        "distance": 15,
                        "metric": 0,
                        "type": "static",
                        "active": True
                    }
                ]
            }

        return self._get("/monitor/router/ipv4")

    def get_static_routes(self) -> Dict[str, Any]:
        """Retrieves configured CMDB IPv4 static routes (/cmdb/router/static)."""
        if self.mock:
            return {
                "status": "success",
                "vdom": self.vdom,
                "results": [
                    {
                        "seq-num": 1,
                        "status": "enable",
                        "dst": "0.0.0.0 0.0.0.0",
                        "gateway": "198.51.100.1",
                        "device": "port1",
                        "distance": 10,
                    },
                    {
                        "seq-num": 2,
                        "status": "enable",
                        "dst": "10.50.0.0 255.255.0.0",
                        "gateway": "198.51.100.254",
                        "device": "port1",
                        "distance": 10,
                    },
                ],
            }

        return self._get("/cmdb/router/static")

    def get_system_logs(self, log_type: str = "event", limit: int = 15) -> Dict[str, Any]:
        """
        Retrieves recent system logs from the FortiGate (defaults to 'event' logs).
        In Mock Mode, retrieves high-fidelity event simulations (e.g. VPN fail, user login).
        """
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {
                        "time": "14:10:02",
                        "date": "2026-07-17",
                        "logid": "0101039002",
                        "type": "event",
                        "subtype": "vpn",
                        "level": "warning",
                        "message": "VPN phase 1 connection negotiation failed",
                        "tunnel": "Branch-2-VPN",
                        "remotegw": "198.51.100.50",
                        "reason": "Pre-shared key mismatch"
                    },
                    {
                        "time": "14:15:30",
                        "date": "2026-07-17",
                        "logid": "0102043005",
                        "type": "event",
                        "subtype": "vpn",
                        "level": "information",
                        "message": "SSL-VPN user jdoe logged in successfully",
                        "user": "jdoe",
                        "srcip": "198.51.100.82",
                        "tunnel_ip": "10.212.134.10"
                    },
                    {
                        "time": "14:22:11",
                        "date": "2026-07-17",
                        "logid": "0100021020",
                        "type": "event",
                        "subtype": "system",
                        "level": "notice",
                        "message": "Configuration changed via REST API",
                        "user": "api_operator",
                        "msg": "updated static route to 10.50.0.0/16"
                    },
                    {
                        "time": "14:30:00",
                        "date": "2026-07-17",
                        "logid": "0100022001",
                        "type": "event",
                        "subtype": "system",
                        "level": "information",
                        "message": "Performance statistics: CPU 12.5%, Memory 45.8%, Sessions 245"
                    }
                ][:limit]
            }

        categories = self._LOG_CATEGORIES.get(str(log_type).strip().lower())
        if categories is None:
            return {
                "status": "error",
                "results": [],
                "message": f"Unsupported log_type '{log_type}'. Use one of: {', '.join(sorted(self._LOG_CATEGORIES))}.",
            }

        # Logs live under /api/v2/log/<device>/<category>, not under /monitor.
        # The subtype in the path is not a filter: FortiOS 7.4 returns every event for event/vpn.
        # So one subtype needs an explicit filter, while all events may take a single request.
        mixed = categories is self._LOG_CATEGORIES["event"]
        errors: List[str] = []
        any_success = False
        for device in ("memory", "disk"):
            entries: List[Dict[str, Any]] = []
            for category in categories:
                try:
                    unfiltered = mixed and category == categories[0]
                    fetched = self._fetch_log_category(device, category, limit, subtype_filter=not unfiltered)
                    entries.extend(fetched)
                    any_success = True
                    if unfiltered and any(e.get("subtype") not in (None, "system") for e in fetched):
                        break  # this FortiOS already returned every event subtype
                except Exception as e:
                    safe_err = self._sanitize_error_text(str(e))
                    logger.warning(f"Could not read {device} log '{category}': {safe_err}")
                    errors.append(f"{device}/{category}: {safe_err}")
                    if category == categories[0]:
                        break  # device unreadable: don't spend retries on every other category
            entries = self._unique_log_entries(entries)
            if entries:
                entries.sort(key=lambda x: (str(x.get("date", "")), str(x.get("time", ""))), reverse=True)
                result: Dict[str, Any] = {"status": "success", "source": device, "results": entries[:limit]}
                if errors:
                    result["errors"] = errors
                return result

        if any_success:
            result = {"status": "success", "results": [], "message": f"No '{log_type}' log entries found."}
            if errors:
                result["errors"] = errors
            return result

        return {
            "status": "error",
            "results": [],
            "errors": errors,
            "message": "Log retrieval failed. This does NOT mean there are no log entries.",
        }

    _LOG_CATEGORIES: Dict[str, tuple] = {
        "event": ("event/system", "event/vpn", "event/user", "event/router", "event/ha"),
        "system": ("event/system",),
        "vpn": ("event/vpn",),
        "user": ("event/user",),
        "router": ("event/router",),
        "ha": ("event/ha",),
        "traffic": ("traffic/forward",),
        "local-traffic": ("traffic/local",),
        "security": ("virus/raw", "ips/raw", "webfilter/raw", "app-ctrl/raw", "anomaly/raw"),
    }

    def _fetch_log_category(
        self, device: str, category: str, limit: int, subtype_filter: bool = True
    ) -> List[Dict[str, Any]]:
        """Reads one FortiOS log category; `/raw` categories may return plain text lines instead of JSON."""
        path = f"/log/{device}/{category}"
        params: Dict[str, Any] = {"rows": limit}
        subtype = None
        if subtype_filter and category.startswith(("event/", "traffic/")):
            subtype = category.split("/")[1]
            params["filter"] = f"subtype=={subtype}"
        if not category.endswith("/raw"):
            results = self._get(path, params=params).get("results")
        else:
            text = self._get_raw(path, params=params)
            try:
                parsed = json.loads(text)
            except ValueError:
                return [self._parse_raw_log_line(line) for line in text.splitlines() if line.strip()]
            results = parsed.get("results") if isinstance(parsed, dict) else parsed
        if results is None:
            return []
        if not isinstance(results, list):
            raise ValueError("unsupported log response shape")
        # Checked here as well, in case a FortiOS version ignores the filter
        return [r for r in results if isinstance(r, dict) and (subtype is None or r.get("subtype", subtype) == subtype)]

    @staticmethod
    def _unique_log_entries(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Drops exact repeats of one log entry, ignoring FortiOS's per-response metadata."""
        unique = {
            json.dumps({k: v for k, v in e.items() if k != "_metadata"}, sort_keys=True, default=str): e
            for e in reversed(entries)
        }
        return list(reversed(unique.values()))

    @staticmethod
    def _parse_raw_log_line(line: str) -> Dict[str, Any]:
        """Parses a FortiOS `key=value key="quoted value"` log line."""
        fields = {k: (q or v) for k, q, v in re.findall(r'([\w-]+)=(?:"([^"]*)"|(\S*))', line)}
        return fields or {"raw": line}

    def _sanitize_error_text(self, text: str) -> str:
        """Redacts configured API token from error strings before returning or logging."""
        sanitized = str(text)
        if self.token:
            sanitized = sanitized.replace(self.token, "[REDACTED]")
        return sanitized

    @staticmethod
    def _validate_path_segment(value: str, param_name: str) -> str:
        """
        Validates and URL-encodes a single FortiOS REST API path segment.
        Rejects empty values, path traversal ('..', '/', '\\'), query/fragment delimiters ('?', '#'),
        and control characters.
        """
        if not isinstance(value, str):
            raise ValueError(f"{param_name} must be a non-empty string.")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError(f"{param_name} must not be empty.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError(f"{param_name} contains illegal control characters.")
        if cleaned in (".", "..") or ".." in cleaned or "/" in cleaned or "\\" in cleaned:
            raise ValueError(f"{param_name} contains illegal path traversal characters: '{cleaned}'")
        if "?" in cleaned or "#" in cleaned or "%" in cleaned:
            raise ValueError(f"{param_name} contains illegal URL delimiter characters: '{cleaned}'")
        return quote(cleaned, safe="")

    @staticmethod
    def _validate_positive_int(value: int, param_name: str) -> int:
        """Strictly validates that a numeric FortiOS object ID is a positive integer."""
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{param_name} must be a positive integer.")
        return value

    def _verify_backup_artifact(self, file_path: Optional[str]) -> int:
        """
        Verifies that a configuration backup file exists, is non-empty,
        and can be read cleanly as valid configuration text.
        Returns the verified byte size.
        """
        if not file_path or not os.path.isfile(file_path):
            raise ValueError(f"Backup artifact does not exist: '{file_path}'")

        size_bytes = os.path.getsize(file_path)
        if size_bytes <= 0:
            raise ValueError(f"Backup artifact is empty (0 bytes): '{file_path}'")

        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()

        stripped = content.strip()
        if not stripped:
            raise ValueError(f"Backup artifact contains only whitespace: '{file_path}'")

        # Reject JSON error envelopes mistakenly saved as .conf
        if stripped.startswith("{") and '"status"' in stripped and '"error"' in stripped:
            raise ValueError(f"Backup artifact appears to be an API error payload, not a FortiOS configuration: '{file_path}'")

        return size_bytes

    def _execute_write_prechecks(self, action_name: str, details: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Validates write permissions, handles dry-run simulation, and enforces fail-closed pre-change backup."""
        if not self.enable_write_actions:
            raise PermissionError(
                "Write/Mitigation actions are currently disabled. Set ENABLE_WRITE_ACTIONS=True in .env "
                "or use the --enable-write CLI flag, and ensure your API key has write permissions."
            )

        if self.dry_run:
            logger.info(f"[DRY RUN] Simulating {action_name}: {details}")
            return {
                "status": "dry_run",
                "action": action_name,
                "message": f"[DRY RUN - No Changes Made] Would execute '{action_name}' on FortiGate with parameters: {details}",
                "parameters": details
            }

        if self.backup_before_write:
            backup_path: Optional[str] = None
            try:
                backup_res = self.backup_configuration()
                backup_path = backup_res.get("file_path") if isinstance(backup_res, dict) else None
                verified_bytes = self._verify_backup_artifact(backup_path)
                logger.info(
                    f"Pre-change configuration backup verified: {backup_path} ({verified_bytes} bytes)"
                )
            except Exception as e:
                safe_reason = self._sanitize_error_text(str(e))
                logger.error(
                    f"Aborting write action '{action_name}': pre-change backup failed ({safe_reason})"
                )
                raise BackupRequiredError(
                    blocked_action=action_name,
                    reason=safe_reason,
                    backup_path=backup_path,
                ) from e

        return None

    def backup_configuration(self, destination_dir: str = ".backups") -> Dict[str, Any]:
        """
        Retrieves a full system configuration snapshot from the FortiGate and saves it locally.
        Verifies the resulting backup file exists, is non-empty, and is readable.
        """
        clean_dir = os.path.normpath(destination_dir)
        os.makedirs(clean_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        host_tag = self.host if self.host else "mock_fortigate"
        safe_host_tag = "".join(c for c in host_tag if c.isalnum() or c in ".-_")
        file_name = f"fortigate_backup_{safe_host_tag}_{timestamp}.conf"
        file_path = os.path.join(clean_dir, file_name)

        if self.mock:
            content = (
                f"# FortiOS Configuration Snapshot (Simulated Backup)\n"
                f"# Hostname: FG-HQ-Primary\n"
                f"# Timestamp: {datetime.now().isoformat()}\n"
                f"# VDOM: {self.vdom}\n"
                f"# Auto-generated before configuration write operation.\n"
                f"config system global\n"
                f"    set hostname \"FG-HQ-Primary\"\n"
                f"end\n"
            )
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(content)
            size_bytes = self._verify_backup_artifact(file_path)

            return {
                "status": "success",
                "file_path": file_path,
                "file_name": file_name,
                "size_bytes": size_bytes,
                "verified": True,
                "message": f"Configuration backup snapshot saved to '{file_path}'.",
                "timestamp": timestamp,
                "scope": "global"
            }

        try:
            content = self._get_raw("/monitor/system/config/backup", params={"scope": "global"})
            if not isinstance(content, str) or not content.strip():
                raise ValueError("FortiGate returned an empty configuration backup response.")
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(content)
            size_bytes = self._verify_backup_artifact(file_path)

            return {
                "status": "success",
                "file_path": file_path,
                "file_name": file_name,
                "size_bytes": size_bytes,
                "verified": True,
                "message": f"Live configuration backup snapshot saved to '{file_path}'.",
                "timestamp": timestamp,
                "scope": "global"
            }
        except TLSVerificationError:
            raise
        except Exception as e:
            safe_err = self._sanitize_error_text(str(e))
            logger.error(f"Failed to backup configuration from FortiGate: {safe_err}")
            raise ConnectionError(f"Configuration backup failed: {safe_err}") from e

    _VPN_RENEGOTIATION_POLLS = 5
    _VPN_RENEGOTIATION_POLL_SECONDS = 2

    def reset_vpn_tunnel(self, p1_name: str) -> Dict[str, Any]:
        """
        Takes each Phase 2 selector of an IPsec tunnel down and brings it back up.

        One selector is cycled at a time, and once one cannot be brought back the others are left
        alone, so a failure never takes down more than it has to. The tunnel must be named exactly.
        """
        precheck = self._execute_write_prechecks("reset_vpn_tunnel", {"p1_name": p1_name})
        if precheck:
            return precheck

        if self.mock:
            return {
                "status": "success",
                "message": f"[Mock Mode] Successfully triggered reset/flush for VPN tunnel '{p1_name}'."
            }

        selectors = self._read_vpn_selectors(p1_name)
        if selectors is None:
            return {
                "status": "not_found",
                "message": f"No IPsec tunnel named '{p1_name}' is reported by the FortiGate. Nothing was reset.",
            }

        report: List[Dict[str, Any]] = []
        for selector in selectors:
            entry = self._cycle_vpn_selector(p1_name, selector)
            report.append(entry)
            if entry["up"] != "accepted":
                break

        changed = [e for e in report if e["up"] == "accepted" and e["down"] in ("accepted", "already_down")]
        stranded = [e["selector"] for e in report if e["up"] != "accepted" and e["down"] in ("accepted", "unknown")]
        if any("unknown" in (e["down"], e["up"]) for e in report):
            status = "unknown"
        elif len(changed) == len(selectors):
            status = "success"
        elif changed or stranded:
            status = "partial"
        else:
            status = "error"

        message = f"Reset {len(changed)} of {len(selectors)} Phase 2 selector(s) of tunnel '{p1_name}'."
        if stranded:
            commands = "; ".join(
                f'diagnose vpn tunnel up "{s["p2name"]}" "{p1_name}" {s["p2serial"]}' for s in selectors if s["p2name"] in stranded
            )
            message += (
                f" WARNING: {', '.join(stranded)} may still be DOWN: it was taken down and could not be confirmed back up. "
                f"Run on the FortiGate: {commands}"
            )
        result: Dict[str, Any] = {"status": status, "message": message, "selectors": report}
        if status == "success":
            result["renegotiated"] = self._wait_for_vpn_selectors(p1_name)
            if not result["renegotiated"]:
                result["message"] += " The selectors have not all come back up yet: check the peer and the VPN event log."
        return result

    def _read_vpn_selectors(self, p1_name: str) -> Optional[List[Dict[str, Any]]]:
        """Returns the Phase 2 selectors of exactly one tunnel, or None if it is not reported."""
        tunnels = self._get("/monitor/vpn/ipsec").get("results")
        if not isinstance(tunnels, list):
            raise ValueError("Unsupported IPsec tunnel list response; nothing was reset.")
        matches = [t for t in tunnels if isinstance(t, dict) and t.get("name") == p1_name]
        if not matches:
            return None
        selectors = matches[0].get("proxyid")
        if len(matches) > 1 or not isinstance(selectors, list) or not selectors:
            raise ValueError(f"The Phase 2 selectors of tunnel '{p1_name}' could not be identified; nothing was reset.")
        for selector in selectors:
            if not isinstance(selector, dict) or not selector.get("p2name") or not isinstance(selector.get("p2serial"), int):
                raise ValueError(f"A Phase 2 selector of tunnel '{p1_name}' has no name or serial; nothing was reset.")
        return selectors

    def _cycle_vpn_selector(self, p1_name: str, selector: Dict[str, Any]) -> Dict[str, Any]:
        """Runs tunnel_down (if up) then tunnel_up. tunnel_up is always attempted once tunnel_down may have been applied."""
        body = {"p1name": p1_name, "p2name": selector["p2name"], "p2serial": selector["p2serial"]}
        entry: Dict[str, Any] = {"selector": selector["p2name"]}

        def send(action: str) -> str:
            try:
                self._post(f"/monitor/vpn/ipsec/tunnel_{action}", json_data=body)
                return "accepted"
            except WriteOutcomeUnknownError as e:
                entry[f"{action}_error"] = str(e)
                return "unknown"
            except Exception as e:
                entry[f"{action}_error"] = self._sanitize_error_text(str(e))
                return "rejected"

        entry["down"] = "already_down" if selector.get("status") == "down" else send("down")
        entry["up"] = send("up")
        return entry

    def _wait_for_vpn_selectors(self, p1_name: str) -> bool:
        """Gives IKE a few seconds to renegotiate. False means not confirmed up, not that it failed."""
        for attempt in range(self._VPN_RENEGOTIATION_POLLS):
            if attempt:
                time.sleep(self._VPN_RENEGOTIATION_POLL_SECONDS)
            try:
                selectors = self._read_vpn_selectors(p1_name)
            except (ConnectionError, ValueError, requests.exceptions.RequestException):
                continue
            if selectors and all(s.get("status") == "up" for s in selectors):
                return True
        return False

    def toggle_interface(self, interface_name: str, status: str) -> Dict[str, Any]:
        """
        Toggles the administrative state of a network interface (up or down).
        """
        encoded_intf = self._validate_path_segment(interface_name, "interface_name")
        clean_intf = interface_name.strip()
        status = status.strip().lower()
        if status not in ("up", "down"):
            raise ValueError("Status parameter must be 'up' or 'down'.")

        precheck = self._execute_write_prechecks("toggle_interface", {"interface_name": clean_intf, "status": status})
        if precheck:
            return precheck

        if self.mock:
            return {
                "status": "success",
                "message": f"[Mock Mode] Successfully set interface '{clean_intf}' status to '{status}'."
            }
        
        return self._put(f"/cmdb/system/interface/{encoded_intf}", json_data={"status": status})

    def add_static_route(self, destination: str, gateway: str, interface: str) -> Dict[str, Any]:
        """
        Configures a static route on the FortiGate CMDB.
        """
        precheck = self._execute_write_prechecks("add_static_route", {
            "destination": destination,
            "gateway": gateway,
            "interface": interface
        })
        if precheck:
            return precheck

        if self.mock:
            return {
                "status": "success",
                "message": f"[Mock Mode] Successfully added static route to '{destination}' via '{gateway}' on '{interface}'."
            }
        
        route_payload = {
            "dst": destination.strip(),
            "gateway": gateway.strip(),
            "device": interface.strip()
        }
        return self._post("/cmdb/router/static", json_data=route_payload)

    def get_bgp_neighbors(self) -> Dict[str, Any]:
        """Retrieves BGP dynamic routing neighbor status details."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {
                        "neighbor": "10.255.0.1",
                        "remote_as": 65001,
                        "state": "Established",
                        "uptime": 86400,
                        "messages_received": 14201,
                        "messages_sent": 14190,
                        "routes_received": 15,
                        "routes_advertised": 10
                    },
                    {
                        "neighbor": "10.255.0.2",
                        "remote_as": 65002,
                        "state": "Active",  # Active state means down (trying to establish TCP handshake)
                        "uptime": 0,
                        "messages_received": 0,
                        "messages_sent": 12,
                        "routes_received": 0,
                        "routes_advertised": 0
                    }
                ]
            }

        return self._get("/monitor/router/bgp/neighbors")

    def get_firewall_policies(self) -> Dict[str, Any]:
        """Retrieves configured firewall security policies."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {
                        "policyid": 1,
                        "name": "Allow-LAN-to-WAN",
                        "srcintf": [{"name": "port3"}],
                        "dstintf": [{"name": "port1"}],
                        "srcaddr": [{"name": "all"}],
                        "dstaddr": [{"name": "all"}],
                        "action": "accept",
                        "service": [{"name": "ALL"}],
                        "status": "enable"
                    },
                    {
                        "policyid": 5,
                        "name": "Block-BGP-Peers",
                        "srcintf": [{"name": "port1"}],
                        "dstintf": [{"name": "port3"}],
                        "srcaddr": [{"name": "all"}],
                        "dstaddr": [{"name": "all"}],
                        "action": "deny",
                        "service": [{"name": "BGP"}],
                        "status": "enable"
                    }
                ]
            }

        return self._get("/cmdb/firewall/policy")

    def get_ospf_neighbors(self) -> Dict[str, Any]:
        """Retrieves OSPF dynamic routing neighbor status details."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {
                        "neighbor_id": "172.16.100.1",
                        "priority": 1,
                        "state": "Full",  # Full state is the correct up state for OSPF adjacency
                        "state_changes": 2,
                        "ip": "172.16.100.1",
                        "interface": "dmz",
                        "options": "0x02",
                        "dead_time": 35
                    },
                    {
                        "neighbor_id": "172.16.100.2",
                        "priority": 1,
                        "state": "Init",  # Init/Down state means adjacency is down
                        "state_changes": 15,
                        "ip": "172.16.100.2",
                        "interface": "port3",
                        "options": "0x00",
                        "dead_time": 0
                    }
                ]
            }

        try:
            return self._get("/monitor/router/ospf/neighbors")
        except Exception as e:
            logger.warning(f"Failed to fetch OSPF neighbors via /monitor/router/ospf/neighbors: {e}. Trying fallback...")
            try:
                return self._get("/monitor/router/ospf")
            except Exception as inner_e:
                raise ConnectionError(f"Could not retrieve OSPF neighbors: {inner_e}")

    def get_sdwan_status(self) -> Dict[str, Any]:
        """Retrieves SD-WAN member status, health-check performance SLA metrics (latency, loss, jitter)."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {
                        "interface": "port1",
                        "status": "up",
                        "health_check": "ISP-A-SLA",
                        "latency_ms": 14.2,
                        "jitter_ms": 1.8,
                        "packet_loss_pct": 0.0,
                        "sla_status": "pass"
                    },
                    {
                        "interface": "port2",
                        "status": "down",
                        "health_check": "ISP-B-SLA",
                        "latency_ms": 0.0,
                        "jitter_ms": 0.0,
                        "packet_loss_pct": 100.0,
                        "sla_status": "fail"
                    }
                ]
            }

        try:
            return self._get("/monitor/virtual-wan/health-check")
        except Exception as e:
            logger.warning(f"Could not fetch SD-WAN health check: {e}. Trying member status fallback...")
            try:
                return self._get("/monitor/virtual-wan/members")
            except Exception as inner_e:
                logger.info(f"SD-WAN monitoring endpoints unavailable or not configured: {inner_e}")
                return {"status": "not_configured", "results": [], "message": "SD-WAN is not configured or endpoint is restricted."}

    def get_ha_status(self) -> Dict[str, Any]:
        """Retrieves High Availability (HA) cluster member status, sync state, and checksums."""
        if self.mock:
            return {
                "status": "success",
                "results": {
                    "mode": "active-passive",
                    "group_id": 0,
                    "sync_status": "in-sync",
                    "checksum_match": True,
                    "members": [
                        {
                            "serial": "FGT60E3G18012345",
                            "hostname": "FG-HQ-Primary",
                            "role": "master",
                            "priority": 200,
                            "cpu": 12.5,
                            "memory": 45.8,
                            "status": "ok"
                        },
                        {
                            "serial": "FGT60E3G18054321",
                            "hostname": "FG-HQ-Secondary",
                            "role": "slave",
                            "priority": 100,
                            "cpu": 8.1,
                            "memory": 42.0,
                            "status": "ok"
                        }
                    ]
                }
            }

        mode: Optional[str] = None
        errors: List[str] = []
        try:
            ha_cfg = self._get("/cmdb/system/ha").get("results")
            if isinstance(ha_cfg, list):
                ha_cfg = ha_cfg[0] if ha_cfg else None
            if isinstance(ha_cfg, dict) and ha_cfg.get("mode"):
                mode = str(ha_cfg["mode"]).strip().lower()
        except Exception as e:
            errors.append(f"HA config: {self._sanitize_error_text(str(e))}")

        if mode == "standalone":
            return {
                "status": "success",
                "results": {"mode": "standalone", "sync_status": "standalone", "members": []},
                "message": "Device operating in standalone mode (HA not enabled).",
            }

        members: Optional[List[Dict[str, Any]]] = None
        try:
            raw = self._get("/monitor/system/ha-checksums", params={"scope": "global"}).get("results")
            if isinstance(raw, list):
                members = [m for m in raw if isinstance(m, dict)]
            else:
                errors.append("HA checksums: unsupported response shape")
        except Exception as e:
            errors.append(f"HA checksums: {self._sanitize_error_text(str(e))}")

        # Never infer "standalone" or "in-sync" from missing data.
        sync_status = "unknown"
        if members is not None and len(members) >= 2:
            mode = mode or "cluster"
            checksums = [m.get("checksum") for m in members]
            if all(isinstance(c, dict) and c for c in checksums):
                sync_status = "in-sync" if all(c == checksums[0] for c in checksums) else "out-of-sync"
        elif members is not None and mode is not None:
            sync_status = "peer-missing"

        result: Dict[str, Any] = {
            "status": "error" if sync_status == "unknown" else "success",
            "results": {"mode": mode or "unknown", "sync_status": sync_status, "members": members or []},
        }
        if sync_status == "unknown":
            result["message"] = "HA state could not be determined. This does NOT mean the unit is standalone or in sync."
        if errors:
            result["errors"] = errors
            logger.warning(f"HA status incomplete: {errors}")
        return result

    def toggle_firewall_policy(self, policy_id: int, status: str) -> Dict[str, Any]:
        """
        Toggles the administrative state of a firewall policy ('enable' or 'disable').
        """
        valid_policy_id = self._validate_positive_int(policy_id, "policy_id")
        status = status.strip().lower()
        if status not in ("enable", "disable"):
            raise ValueError("Status parameter must be 'enable' or 'disable'.")

        precheck = self._execute_write_prechecks("toggle_firewall_policy", {"policy_id": valid_policy_id, "status": status})
        if precheck:
            return precheck

        if self.mock:
            return {
                "status": "success",
                "message": f"[Mock Mode] Successfully set firewall policy ID '{valid_policy_id}' status to '{status}'."
            }

        return self._put(f"/cmdb/firewall/policy/{valid_policy_id}", json_data={"status": status})

    def apply_policy_hardening(self, policy_id: int, utm_profiles: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        """
        Applies UTM security profiles (AV, IPS, WebFilter, SSL-SSH inspection) and full logging
        to a specific firewall policy via the REST CMDB API.
        """
        valid_policy_id = self._validate_positive_int(policy_id, "policy_id")
        precheck = self._execute_write_prechecks("apply_policy_hardening", {"policy_id": valid_policy_id})
        if precheck:
            return precheck

        if self.mock:
            return {
                "status": "success",
                "message": f"[Mock Mode] Successfully applied UTM hardening to firewall policy ID {valid_policy_id}."
            }

        # Discover available profile names on the unit dynamically
        profiles = utm_profiles or {}
        av_profile = profiles.get("av_profile")
        ips_sensor = profiles.get("ips_sensor")
        webfilter_profile = profiles.get("webfilter_profile")
        ssl_ssh_profile = profiles.get("ssl_ssh_profile")

        if not av_profile or not ips_sensor or not webfilter_profile or not ssl_ssh_profile:
            try:
                av_list = [p.get("name") for p in self._get("/cmdb/antivirus/profile").get("results", [])]
                av_profile = av_profile or ("default" if "default" in av_list else (av_list[0] if av_list else ""))
            except Exception:
                av_profile = av_profile or "default"

            try:
                ips_list = [p.get("name") for p in self._get("/cmdb/ips/sensor").get("results", [])]
                ips_sensor = ips_sensor or ("all_default" if "all_default" in ips_list else ("default" if "default" in ips_list else (ips_list[0] if ips_list else "")))
            except Exception:
                ips_sensor = ips_sensor or "all_default"

            try:
                wf_list = [p.get("name") for p in self._get("/cmdb/webfilter/profile").get("results", [])]
                webfilter_profile = webfilter_profile or ("default" if "default" in wf_list else (wf_list[0] if wf_list else ""))
            except Exception:
                webfilter_profile = webfilter_profile or "default"

            try:
                ssl_list = [p.get("name") for p in self._get("/cmdb/firewall/ssl-ssh-profile").get("results", [])]
                ssl_ssh_profile = ssl_ssh_profile or ("certificate-inspection" if "certificate-inspection" in ssl_list else (ssl_list[0] if ssl_list else ""))
            except Exception:
                ssl_ssh_profile = ssl_ssh_profile or "certificate-inspection"

        payload = {
            "utm-status": "enable",
            "logtraffic": "all"
        }
        if av_profile:
            payload["av-profile"] = av_profile
        if ips_sensor:
            payload["ips-sensor"] = ips_sensor
        if webfilter_profile:
            payload["webfilter-profile"] = webfilter_profile
        if ssl_ssh_profile:
            payload["ssl-ssh-profile"] = ssl_ssh_profile

        logger.info(f"Applying hardening to firewall policy {valid_policy_id}: {payload}")
        return self._put(f"/cmdb/firewall/policy/{valid_policy_id}", json_data=payload)

    def disconnect_ssl_vpn_user(self, username: str) -> Dict[str, Any]:
        """
        Disconnects an active SSL-VPN user session.
        """
        username = username.strip()
        if not username:
            raise ValueError("Username parameter must not be empty.")

        precheck = self._execute_write_prechecks("disconnect_ssl_vpn_user", {"username": username})
        if precheck:
            return precheck

        if self.mock:
            return {
                "status": "success",
                "message": f"[Mock Mode] Successfully disconnected SSL-VPN session for user '{username}'."
            }

        # FortiOS terminates sessions by index, so resolve the user's current sessions first.
        sessions = self._get("/monitor/vpn/ssl").get("results")
        if not isinstance(sessions, list):
            raise ValueError("Unsupported SSL-VPN session list response; no session was disconnected.")
        indexes = [
            s["index"] for s in sessions
            if isinstance(s, dict) and s.get("user_name") == username and isinstance(s.get("index"), int)
        ]
        if not indexes:
            return {
                "status": "not_found",
                "message": f"No active SSL-VPN session found for user '{username}'. Nothing was disconnected.",
                "disconnected_sessions": [],
            }

        done: List[int] = []
        failed: List[Dict[str, Any]] = []
        for index in indexes:
            try:
                self._post("/monitor/vpn/ssl/delete", json_data={"type": "websession", "index": index})
                done.append(index)
            except WriteOutcomeUnknownError as e:
                failed.append({"index": index, "outcome": "unknown", "error": str(e)})
            except Exception as e:
                failed.append({"index": index, "outcome": "not_applied", "error": self._sanitize_error_text(str(e))})
        if any(f["outcome"] == "unknown" for f in failed):
            status = "unknown"
        else:
            status = "success" if not failed else ("partial" if done else "error")
        return {
            "status": status,
            "message": f"Disconnected {len(done)} of {len(indexes)} SSL-VPN session(s) for user '{username}'.",
            "disconnected_sessions": done,
            "failed_sessions": failed,
        }

    def get_vdom_list(self) -> Dict[str, Any]:
        """Retrieves the list of configured Virtual Domains (VDOMs) on the FortiGate."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {"name": "root", "short_name": "root", "vcluster_id": 1},
                    {"name": "DMZ-VDOM", "short_name": "dmz_vdom", "vcluster_id": 1},
                    {"name": "Guest-VDOM", "short_name": "guest_vdom", "vcluster_id": 1}
                ]
            }

        return self._get("/cmdb/system/vdom")

    def get_arp_table(self) -> Dict[str, Any]:
        """Retrieves the active IPv4 ARP address resolution table."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {"ip": "198.51.100.1", "mac": "00:09:0f:aa:bb:01", "interface": "port1", "state": "reachable"},
                    {"ip": "198.51.100.254", "mac": "00:09:0f:aa:bb:fe", "interface": "port1", "state": "reachable"},
                    {"ip": "192.168.1.100", "mac": "f4:8e:38:12:34:56", "interface": "port3", "state": "reachable"},
                    {"ip": "10.0.1.50", "mac": "52:54:00:12:34:56", "interface": "dmz", "state": "reachable"}
                ]
            }

        try:
            return self._get("/monitor/network/arp")
        except Exception as e:
            logger.warning(f"Failed to fetch ARP table via /monitor/network/arp: {e}. Trying fallback...")
            return self._get("/monitor/system/arp")

    def get_dhcp_leases(self) -> Dict[str, Any]:
        """Retrieves active DHCP client lease assignments and reservations."""
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {"ip": "192.168.1.100", "mac": "f4:8e:38:12:34:56", "hostname": "Workstation-Fin-01", "interface": "port3", "lease_expire": 86400, "status": "active"},
                    {"ip": "192.168.1.101", "mac": "f4:8e:38:98:76:54", "hostname": "Printer-HQ-Color", "interface": "port3", "lease_expire": 43200, "status": "active"},
                    {"ip": "10.0.1.50", "mac": "52:54:00:12:34:56", "hostname": "DMZ-Web-Staging", "interface": "dmz", "lease_expire": 86400, "status": "active"}
                ]
            }

        try:
            return self._get("/monitor/system/dhcp")
        except Exception as e:
            logger.warning(f"Failed to fetch DHCP leases via /monitor/system/dhcp: {e}. Trying fallback...")
            return self._get("/monitor/system/dhcp/status")

    def get_fortiguard_status(self) -> Dict[str, Any]:
        """
        Retrieves FortiGuard security subscription status, package versions, and license expiry.
        """
        if self.mock:
            return {
                "status": "success",
                "results": {
                    "connection": "connected",
                    "server": "usfortiguard.fortinet.net",
                    "antivirus": {
                        "status": "valid",
                        "version": "92.00124",
                        "engine_version": "6.00287",
                        "expiry": "2027-12-31",
                        "last_update": "2026-08-19 04:12:00"
                    },
                    "ips": {
                        "status": "valid",
                        "version": "24.00891",
                        "engine_version": "7.00412",
                        "expiry": "2027-12-31",
                        "last_update": "2026-08-19 06:30:00"
                    },
                    "web_filter": {
                        "status": "valid",
                        "version": "27.00045",
                        "expiry": "2027-12-31"
                    },
                    "industrial_db": {
                        "status": "valid",
                        "version": "21.00140",
                        "expiry": "2027-12-31"
                    },
                    "outbreak_prevention": {
                        "status": "valid",
                        "expiry": "2027-12-31"
                    }
                }
            }

        try:
            raw = self._get("/monitor/license/status").get("results")
        except Exception as e:
            safe_err = self._sanitize_error_text(str(e))
            logger.warning(f"Could not retrieve license status: {safe_err}")
            return {
                "status": "error",
                "results": {},
                "error": safe_err,
                "message": "License status could not be read. This does NOT mean subscriptions are valid.",
            }
        if not isinstance(raw, dict):
            return {"status": "error", "results": {}, "message": "Unsupported license status response shape."}

        # Normalize the engines used by the audit and CLI: FortiOS reports an active licence as "licensed".
        results = dict(raw)
        for name, source in (("antivirus", "antivirus"), ("ips", "ips"), ("web_filter", "web_filtering")):
            entry = raw.get(source)
            if isinstance(entry, dict) and entry.get("status"):
                fos_status = entry["status"]
                results[name] = {
                    **entry,
                    "status": "valid" if fos_status == "licensed" else fos_status,
                    "fortios_status": fos_status,
                }
        return {"status": "success", "results": results}

    def get_quarantined_ips(self) -> Dict[str, Any]:
        """
        Retrieves currently banned/quarantined IP addresses from the FortiGate user ban table.
        """
        if self.mock:
            return {
                "status": "success",
                "results": [
                    {
                        "ip": "198.51.100.99",
                        "created": 1724150000,
                        "expires": 1724153600,
                        "source": "admin",
                        "reason": "Brute-force SSH attack detected"
                    }
                ]
            }

        try:
            return self._get("/monitor/user/banned")
        except Exception as e:
            safe_err = self._sanitize_error_text(str(e))
            logger.warning(f"Could not fetch banned users/IPs from /monitor/user/banned: {safe_err}")
            return {
                "status": "error",
                "results": None,
                "error": safe_err,
                "message": f"Failed to retrieve banned/quarantined IPs: {safe_err}",
            }

    def quarantine_ip_address(self, ip_address: str, duration_seconds: int = 3600, reason: str = "") -> Dict[str, Any]:
        """
        Bans / quarantines an IP address on the FortiGate to immediately block traffic from a malicious or compromised endpoint.
        """
        ip_clean = ip_address.strip()
        if not ip_clean:
            raise ValueError("IP address must not be empty.")

        precheck = self._execute_write_prechecks("quarantine_ip_address", {
            "ip_address": ip_clean,
            "duration_seconds": duration_seconds,
            "reason": reason
        })
        if precheck:
            return precheck

        if self.mock:
            return {
                "status": "success",
                "message": f"[Mock Mode] Successfully quarantined IP address '{ip_clean}' for {duration_seconds}s. Reason: {reason or 'Threat containment'}",
                "ip": ip_clean,
                "duration_seconds": duration_seconds
            }

        payload = {
            "ip_addresses": [ip_clean],
            "expiry": duration_seconds
        }
        return self._post("/monitor/user/banned/add_users", json_data=payload)

    def get_top_sessions(self, limit: int = 10, sort_by: str = "bytes") -> Dict[str, Any]:
        """
        Retrieves active network sessions from the FortiGate firewall session table,
        sorted by bandwidth consumption (bytes), packet counts, or duration.
        """
        if self.mock:
            mock_sessions = [
                {
                    "session_id": 10421,
                    "proto": "tcp",
                    "proto_name": "HTTPS",
                    "src_ip": "192.168.1.100",
                    "src_port": 54122,
                    "dst_ip": "142.250.190.46",
                    "dst_port": 443,
                    "duration": 1840,
                    "bytes": 2840920140,
                    "packets": 2104921,
                    "policy_id": 1,
                    "interface": "port1",
                    "nat_src": "198.51.100.2"
                },
                {
                    "session_id": 10422,
                    "proto": "tcp",
                    "proto_name": "SMB / File Backup",
                    "src_ip": "192.168.1.50",
                    "src_port": 49201,
                    "dst_ip": "10.0.1.50",
                    "dst_port": 445,
                    "duration": 3600,
                    "bytes": 18492019482,
                    "packets": 14920192,
                    "policy_id": 1,
                    "interface": "dmz",
                    "nat_src": "none"
                },
                {
                    "session_id": 10423,
                    "proto": "tcp",
                    "proto_name": "SSH",
                    "src_ip": "198.51.100.99",
                    "src_port": 41209,
                    "dst_ip": "198.51.100.2",
                    "dst_port": 22,
                    "duration": 45,
                    "bytes": 12840,
                    "packets": 120,
                    "policy_id": 5,
                    "interface": "port1",
                    "nat_src": "none"
                },
                {
                    "session_id": 10424,
                    "proto": "udp",
                    "proto_name": "DNS",
                    "src_ip": "192.168.1.100",
                    "src_port": 61240,
                    "dst_ip": "8.8.8.8",
                    "dst_port": 53,
                    "duration": 12,
                    "bytes": 4820,
                    "packets": 32,
                    "policy_id": 1,
                    "interface": "port1",
                    "nat_src": "198.51.100.2"
                },
                {
                    "session_id": 10425,
                    "proto": "tcp",
                    "proto_name": "HTTPS Cloud Sync",
                    "src_ip": "192.168.1.101",
                    "src_port": 58921,
                    "dst_ip": "52.95.120.34",
                    "dst_port": 443,
                    "duration": 720,
                    "bytes": 524288000,
                    "packets": 390200,
                    "policy_id": 1,
                    "interface": "port1",
                    "nat_src": "198.51.100.2"
                }
            ]

            sort_key = "bytes"
            if sort_by in ("packets", "duration"):
                sort_key = sort_by
            sorted_sessions = sorted(mock_sessions, key=lambda s: s.get(sort_key, 0), reverse=True)[:limit]

            src_bytes = {}
            dst_bytes = {}
            for s in sorted_sessions:
                src_bytes[s["src_ip"]] = src_bytes.get(s["src_ip"], 0) + s["bytes"]
                dst_bytes[s["dst_ip"]] = dst_bytes.get(s["dst_ip"], 0) + s["bytes"]

            return {
                "status": "success",
                "total_active_sessions": 245,
                "returned_sessions_count": len(sorted_sessions),
                "sort_by": sort_key,
                "top_source_ips": sorted([{"ip": ip, "total_bytes": b} for ip, b in src_bytes.items()], key=lambda x: x["total_bytes"], reverse=True),
                "top_destination_ips": sorted([{"ip": ip, "total_bytes": b} for ip, b in dst_bytes.items()], key=lambda x: x["total_bytes"], reverse=True),
                "results": sorted_sessions
            }

        try:
            params = {"count": limit}
            if sort_by in ("bytes", "packets", "duration"):
                params["sort_by"] = sort_by
            return self._get("/monitor/firewall/session", params=params)
        except Exception as e:
            logger.warning(f"Could not retrieve sessions via /monitor/firewall/session: {e}")
            return {"status": "warning", "results": [], "message": f"Session table query failed: {e}"}




