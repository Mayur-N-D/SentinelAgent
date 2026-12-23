import os

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("DEMO_MODE", "true")
os.environ.setdefault("ENVIRONMENT", "test")

from unittest.mock import MagicMock
import nmap
from fastapi.testclient import TestClient

from app.core.db import Base, engine
from app.main import app
from app.services import network_scanner

Base.metadata.create_all(engine)
client = TestClient(app)

ALICE = {"X-Operator-Key": "demo-alice-key-2026"}  # analyst
BOB = {"X-Operator-Key": "demo-bob-key-2026"}  # approver
CHARLIE = {"X-Operator-Key": "demo-charlie-key-2026"}  # admin


class _FakeHost(dict):
    def __init__(self, hostname: str, state: str, protocols: dict):
        super().__init__(protocols)
        self._hostname = hostname
        self._state = state

    def hostname(self):
        return self._hostname

    def state(self):
        return self._state

    def all_protocols(self):
        return list(self.keys())


class _FakePortScanner:
    def __init__(self, nmap_search_path=()):
        self._hosts = {
            "127.0.0.1": _FakeHost(
                "localhost",
                "up",
                {
                    "tcp": {
                        5432: {
                            "state": "open",
                            "name": "postgresql",
                            "product": "PostgreSQL DB",
                            "version": "16.2",
                        },
                        8000: {
                            "state": "open",
                            "name": "http",
                            "product": "uvicorn",
                            "version": "",
                        },
                    }
                },
            )
        }
        self.last_call = None

    def nmap_version(self):
        return (7, 99)

    def scan(self, hosts="127.0.0.1", ports=None, arguments="-sV", sudo=False, timeout=0):
        self.last_call = {"hosts": hosts, "arguments": arguments, "timeout": timeout}

    def all_hosts(self):
        return list(self._hosts.keys())

    def __getitem__(self, host):
        return self._hosts[host]


def test_scanner_requires_auth():
    assert client.get("/api/v1/scanner/config").status_code == 401
    assert client.get("/api/v1/scanner/scans").status_code == 401
    assert client.post("/api/v1/scanner/scans", json={"target": "127.0.0.1"}).status_code == 401


def test_scanner_rbac_approver_read_only():
    assert client.get("/api/v1/scanner/config", headers=BOB).status_code == 200
    assert client.get("/api/v1/scanner/scans", headers=BOB).status_code == 200
    res = client.post(
        "/api/v1/scanner/scans",
        headers=BOB,
        json={"target": "127.0.0.1", "profile": "quick"},
    )
    assert res.status_code == 403


def test_scanner_rejects_unauthorized_and_malicious_targets(monkeypatch):
    monkeypatch.setattr(network_scanner, "find_nmap_executable", lambda: "nmap")
    bad_targets = [
        "8.8.8.8",
        "example.com",
        "127.0.0.1; whoami",
        "127.0.0.1 && dir",
        "-sS",
        "127.0.0.0/24",
        "127.0.0.1 --script=vuln",
        "",
    ]
    for bad in bad_targets:
        res = client.post(
            "/api/v1/scanner/scans",
            headers=ALICE,
            json={"target": bad, "profile": "quick"},
        )
        assert res.status_code in (400, 422), f"Expected rejection for target={bad!r}, got {res.status_code}"


def test_scanner_rejects_unknown_profile_and_extra_args(monkeypatch):
    monkeypatch.setattr(network_scanner, "find_nmap_executable", lambda: "nmap")
    r1 = client.post(
        "/api/v1/scanner/scans",
        headers=ALICE,
        json={"target": "127.0.0.1", "profile": "arbitrary_vuln_scan"},
    )
    assert r1.status_code == 400

    r2 = client.post(
        "/api/v1/scanner/scans",
        headers=ALICE,
        json={"target": "127.0.0.1", "profile": "quick", "arguments": "--script=default"},
    )
    assert r2.status_code == 422


def test_scanner_returns_503_when_nmap_missing(monkeypatch):
    def missing():
        raise network_scanner.ScannerUnavailableError("Nmap executable is not installed.")

    monkeypatch.setattr(network_scanner, "find_nmap_executable", missing)
    res = client.post(
        "/api/v1/scanner/scans",
        headers=ALICE,
        json={"target": "127.0.0.1", "profile": "quick"},
    )
    assert res.status_code == 503


def test_scanner_completed_scan_persists_results_and_audit(monkeypatch):
    monkeypatch.setattr(network_scanner, "find_nmap_executable", lambda: "nmap")
    monkeypatch.setattr(network_scanner.nmap, "PortScanner", _FakePortScanner)

    res = client.post(
        "/api/v1/scanner/scans",
        headers=ALICE,
        json={"target": "127.0.0.1", "profile": "quick"},
    )
    assert res.status_code == 202
    scan_id = res.json()["id"]

    # TestClient executes FastAPI BackgroundTasks synchronously before returning.
    detail = client.get(f"/api/v1/scanner/scans/{scan_id}", headers=ALICE)
    assert detail.status_code == 200
    body = detail.json()
    assert body["status"] == "completed"
    assert body["hosts_found"] == 1
    assert body["open_ports_count"] == 2
    assert body["results"][0]["host"] == "127.0.0.1"
    assert body["results"][0]["ports"][0]["port"] == 5432
    assert body["results"][0]["ports"][0]["service"] == "postgresql"
    assert body["results"][0]["ports"][1]["port"] == 8000

    history = client.get("/api/v1/scanner/scans", headers=BOB)
    assert history.status_code == 200
    assert any(item["id"] == scan_id for item in history.json())

    audit = client.get(f"/api/v1/scanner/scans/{scan_id}/audit", headers=CHARLIE)
    assert audit.status_code == 200
    assert audit.json()["valid"] is True
    event_types = [e["event_type"] for e in audit.json()["events"]]
    assert "network_scan.started" in event_types
    assert "network_scan.completed" in event_types


def test_scanner_timeout_recorded_safely(monkeypatch):
    monkeypatch.setattr(network_scanner, "find_nmap_executable", lambda: "nmap")

    class _TimeoutScanner:
        def __init__(self, nmap_search_path=()):
            pass

        def nmap_version(self):
            return (7, 99)

        def scan(self, *args, **kwargs):
            raise nmap.PortScannerTimeout("timeout")

    monkeypatch.setattr(network_scanner.nmap, "PortScanner", _TimeoutScanner)

    res = client.post(
        "/api/v1/scanner/scans",
        headers=CHARLIE,
        json={"target": "localhost", "profile": "web_ports"},
    )
    assert res.status_code == 202
    scan_id = res.json()["id"]

    detail = client.get(f"/api/v1/scanner/scans/{scan_id}", headers=CHARLIE)
    assert detail.json()["status"] == "timeout"
    assert "timeout" in detail.json()["error_message"].lower()

    audit = client.get(f"/api/v1/scanner/scans/{scan_id}/audit", headers=CHARLIE)
    assert audit.json()["valid"] is True
    assert any(e["event_type"] == "network_scan.timeout" for e in audit.json()["events"])


def test_scanner_failure_recorded_safely(monkeypatch):
    monkeypatch.setattr(network_scanner, "find_nmap_executable", lambda: "nmap")

    class _FailScanner:
        def __init__(self, nmap_search_path=()):
            pass

        def nmap_version(self):
            return (7, 99)

        def scan(self, *args, **kwargs):
            raise nmap.PortScannerError("simulated failure")

    monkeypatch.setattr(network_scanner.nmap, "PortScanner", _FailScanner)

    res = client.post(
        "/api/v1/scanner/scans",
        headers=ALICE,
        json={"target": "127.0.0.1", "profile": "db_ports"},
    )
    assert res.status_code == 202
    scan_id = res.json()["id"]

    detail = client.get(f"/api/v1/scanner/scans/{scan_id}", headers=ALICE)
    assert detail.json()["status"] == "failed"
    assert "simulated failure" in detail.json()["error_message"]

    audit = client.get(f"/api/v1/scanner/scans/{scan_id}/audit", headers=ALICE)
    assert audit.json()["valid"] is True
    assert any(e["event_type"] == "network_scan.failed" for e in audit.json()["events"])


def test_scanner_404_for_missing_scan():
    assert client.get("/api/v1/scanner/scans/missing-id", headers=ALICE).status_code == 404
    assert client.get("/api/v1/scanner/scans/missing-id/audit", headers=ALICE).status_code == 404
