import ipaddress
import os
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

import nmap
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import SessionLocal
from app.models.entities import NetworkScan
from app.services.audit import append_audit

_TARGET_CHARS_RE = re.compile(r"^[A-Za-z0-9.:-]+$")
_DOC_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_WINDOWS_NMAP_CANDIDATES = (
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
)

SCAN_PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "id": "quick",
        "name": "Quick Local Port Check",
        "description": "Fast TCP connect scan of top 100 common ports (no OS/script execution).",
        "arguments": "-sT -Pn -T4 -F --open",
        "timeout_seconds": 30,
    },
    "common_services": {
        "id": "common_services",
        "name": "Common Services & Versions",
        "description": "TCP connect scan with light version detection on common admin, web, and database ports.",
        "arguments": (
            "-sT -Pn -sV --version-light -T4 "
            "-p 21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5173,5432,6379,8000,8080,8443"
        ),
        "timeout_seconds": 60,
    },
    "web_ports": {
        "id": "web_ports",
        "name": "Web Services Profile",
        "description": "Checks common HTTP/HTTPS development and application service ports.",
        "arguments": "-sT -Pn -sV --version-light -T4 -p 80,443,3000,4173,5000,5173,8000,8080,8443,9000",
        "timeout_seconds": 45,
    },
    "db_ports": {
        "id": "db_ports",
        "name": "Database Ports Profile",
        "description": "Checks common local database service ports with light version detection.",
        "arguments": "-sT -Pn -sV --version-light -T4 -p 1433,1521,3306,5432,6379,9200,27017",
        "timeout_seconds": 45,
    },
}


class ScanValidationError(ValueError):
    """Raised when a scan target or profile violates validation/policy rules."""


class ScannerUnavailableError(RuntimeError):
    """Raised when the Nmap executable cannot be found or initialized."""


def get_allowed_targets() -> list[str]:
    raw = settings.nmap_allowed_targets or "127.0.0.1,localhost,::1"
    return [item.strip() for item in raw.split(",") if item.strip()]


def list_profiles() -> list[dict[str, Any]]:
    max_timeout = max(5, int(settings.nmap_scan_timeout_seconds))
    return [
        {
            "id": p["id"],
            "name": p["name"],
            "description": p["description"],
            "timeout_seconds": min(int(p["timeout_seconds"]), max_timeout),
        }
        for p in SCAN_PROFILES.values()
    ]


def find_nmap_executable() -> str:
    configured = (settings.nmap_path or "").strip()
    if configured:
        if os.path.isfile(configured):
            return configured
        raise ScannerUnavailableError("Configured NMAP_PATH executable was not found.")

    on_path = shutil.which("nmap")
    if on_path:
        return on_path

    for candidate in _WINDOWS_NMAP_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate

    raise ScannerUnavailableError("Nmap executable is not installed or not found on PATH.")


def get_scanner_status() -> dict[str, Any]:
    try:
        exe = find_nmap_executable()
        nm = nmap.PortScanner(nmap_search_path=(exe,))
        ver = nm.nmap_version()
        version_str = f"{ver[0]}.{ver[1]}" if isinstance(ver, tuple) and len(ver) >= 2 else str(ver)
        return {
            "available": True,
            "nmap_version": version_str,
            "profiles": list_profiles(),
            "allowed_targets": get_allowed_targets(),
            "max_timeout_seconds": max(5, int(settings.nmap_scan_timeout_seconds)),
        }
    except Exception as exc:
        return {
            "available": False,
            "nmap_version": None,
            "reason": str(exc),
            "profiles": list_profiles(),
            "allowed_targets": get_allowed_targets(),
            "max_timeout_seconds": max(5, int(settings.nmap_scan_timeout_seconds)),
        }


def _is_safe_lab_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.is_loopback or ip_obj.is_private:
        return True
    return any(ip_obj in net for net in _DOC_NETWORKS)


def validate_profile(profile_id: str) -> dict[str, Any]:
    key = (profile_id or "").strip()
    profile = SCAN_PROFILES.get(key)
    if not profile:
        allowed = ", ".join(SCAN_PROFILES.keys())
        raise ScanValidationError(f"Invalid scan profile '{key}'. Choose one of: {allowed}.")
    return profile


def validate_target(target: str) -> tuple[str, bool]:
    """Validate a single scan target against strict syntax and allowlist rules.

    Returns (normalized_target, is_ipv6).
    """
    cleaned = (target or "").strip()
    if not cleaned:
        raise ScanValidationError("Scan target is required.")
    if len(cleaned) > 120:
        raise ScanValidationError("Scan target is too long.")
    if cleaned.startswith("-"):
        raise ScanValidationError("Invalid scan target format.")
    if not _TARGET_CHARS_RE.match(cleaned):
        raise ScanValidationError(
            "Scan target contains disallowed characters. Specify a single authorized hostname or IP."
        )

    allowlist = get_allowed_targets()
    allowlist_lower = {entry.lower() for entry in allowlist}

    # Check if target is an IP address.
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not _is_safe_lab_ip(ip_obj):
            raise ScanValidationError(
                "Only localhost, private, and explicitly authorized lab IP addresses may be scanned."
            )
        allowed = False
        for entry in allowlist:
            if entry.lower() == cleaned.lower():
                allowed = True
                break
            try:
                net = ipaddress.ip_network(entry, strict=False)
                if ip_obj in net:
                    allowed = True
                    break
            except ValueError:
                continue
        if not allowed:
            raise ScanValidationError(
                f"Target '{cleaned}' is not in the authorized lab target allowlist."
            )
        return str(ip_obj), (ip_obj.version == 6)

    # Hostname target: must match allowlist explicitly (e.g. 'localhost').
    lowered = cleaned.lower()
    if lowered not in allowlist_lower:
        raise ScanValidationError(
            f"Target '{cleaned}' is not in the authorized lab target allowlist."
        )
    return lowered, False


def _parse_scan_results(nm: nmap.PortScanner) -> tuple[list[dict[str, Any]], int]:
    hosts: list[dict[str, Any]] = []
    open_ports_total = 0

    for host in sorted(nm.all_hosts()):
        host_data = nm[host]
        hostname = host_data.hostname() or ""
        state = host_data.state() or "unknown"
        ports: list[dict[str, Any]] = []

        for proto in sorted(host_data.all_protocols()):
            proto_ports = host_data[proto]
            for port_num in sorted(proto_ports.keys()):
                info = proto_ports[port_num]
                port_state = str(info.get("state") or "unknown")
                if port_state == "open":
                    open_ports_total += 1
                ports.append(
                    {
                        "port": int(port_num),
                        "protocol": str(proto),
                        "state": port_state,
                        "service": str(info.get("name") or ""),
                        "product": str(info.get("product") or ""),
                        "version": str(info.get("version") or ""),
                    }
                )

        hosts.append(
            {
                "host": str(host),
                "hostname": hostname,
                "state": state,
                "ports": ports,
            }
        )

    return hosts, open_ports_total


def serialize_scan(row: NetworkScan) -> dict[str, Any]:
    return {
        "id": row.id,
        "target": row.target,
        "profile": row.profile,
        "status": row.status,
        "nmap_version": row.nmap_version,
        "hosts_found": row.hosts_found,
        "open_ports_count": row.open_ports_count,
        "results": row.results or [],
        "summary": row.summary,
        "error_message": row.error_message,
        "duration_seconds": row.duration_seconds,
        "started_by": row.started_by,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def create_scan_record(
    db: Session,
    target: str,
    profile_id: str,
    operator_id: str,
) -> tuple[NetworkScan, dict[str, Any], bool, str]:
    """Validate inputs, check Nmap availability, persist a running NetworkScan, and log audit start."""
    normalized_target, is_ipv6 = validate_target(target)
    profile = validate_profile(profile_id)
    exe_path = find_nmap_executable()

    scan = NetworkScan(
        target=normalized_target,
        profile=profile["id"],
        status="running",
        started_by=operator_id,
        summary=f"Scan running against {normalized_target} using profile '{profile['id']}'.",
    )
    db.add(scan)
    db.flush()
    append_audit(
        db,
        scan.id,
        operator_id,
        "network_scan.started",
        {"target": normalized_target, "profile": profile["id"]},
    )
    db.commit()
    db.refresh(scan)
    return scan, profile, is_ipv6, exe_path


def run_scan_job(
    scan_id: str,
    profile: dict[str, Any],
    is_ipv6: bool,
    exe_path: str,
    operator_id: str,
) -> None:
    """Execute the validated Nmap scan in a background task with its own DB session."""
    started = time.monotonic()
    effective_timeout = max(
        5,
        min(int(profile["timeout_seconds"]), int(settings.nmap_scan_timeout_seconds)),
    )
    args = f"{'-6 ' if is_ipv6 else ''}{profile['arguments']} --host-timeout {effective_timeout}s"

    with SessionLocal() as db:
        scan = db.get(NetworkScan, scan_id)
        if not scan:
            return
        try:
            nm = nmap.PortScanner(nmap_search_path=(exe_path,))
            ver = nm.nmap_version()
            if isinstance(ver, tuple) and len(ver) >= 2:
                scan.nmap_version = f"{ver[0]}.{ver[1]}"

            nm.scan(hosts=scan.target, arguments=args, timeout=effective_timeout + 5)
            hosts, open_ports_total = _parse_scan_results(nm)
            duration = round(time.monotonic() - started, 2)

            scan.status = "completed"
            scan.hosts_found = len(hosts)
            scan.open_ports_count = open_ports_total
            scan.results = hosts
            scan.duration_seconds = duration
            scan.completed_at = datetime.now(timezone.utc)
            scan.summary = (
                f"Scanned {len(hosts)} host(s) on {scan.target}; "
                f"found {open_ports_total} open port(s) in {duration}s."
            )
            append_audit(
                db,
                scan.id,
                operator_id,
                "network_scan.completed",
                {
                    "target": scan.target,
                    "profile": scan.profile,
                    "hosts_found": len(hosts),
                    "open_ports_count": open_ports_total,
                    "duration_seconds": duration,
                },
            )
            db.commit()
        except (nmap.PortScannerTimeout, subprocess.TimeoutExpired):
            duration = round(time.monotonic() - started, 2)
            scan.status = "timeout"
            scan.duration_seconds = duration
            scan.completed_at = datetime.now(timezone.utc)
            scan.error_message = f"Scan exceeded timeout limit of {effective_timeout}s."
            scan.summary = scan.error_message
            append_audit(
                db,
                scan.id,
                operator_id,
                "network_scan.timeout",
                {"target": scan.target, "profile": scan.profile, "timeout_seconds": effective_timeout},
            )
            db.commit()
        except (nmap.PortScannerError, FileNotFoundError, OSError) as exc:
            duration = round(time.monotonic() - started, 2)
            scan.status = "failed"
            scan.duration_seconds = duration
            scan.completed_at = datetime.now(timezone.utc)
            scan.error_message = f"Nmap execution failed: {str(exc)[:300]}"
            scan.summary = "Scan failed during Nmap execution."
            append_audit(
                db,
                scan.id,
                operator_id,
                "network_scan.failed",
                {"target": scan.target, "profile": scan.profile, "error": str(exc)[:200]},
            )
            db.commit()
        except Exception as exc:
            duration = round(time.monotonic() - started, 2)
            scan.status = "failed"
            scan.duration_seconds = duration
            scan.completed_at = datetime.now(timezone.utc)
            scan.error_message = f"Unexpected scan error: {type(exc).__name__}"
            scan.summary = "Scan failed due to an unexpected error."
            append_audit(
                db,
                scan.id,
                operator_id,
                "network_scan.failed",
                {"target": scan.target, "profile": scan.profile, "error": type(exc).__name__},
            )
            db.commit()
