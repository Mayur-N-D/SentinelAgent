"""Python event simulator for SentinelAgent live event ingestion."""
import argparse
import json
import random
import time
import urllib.request
from datetime import datetime, timezone

NORMAL_EVENTS = [
    {"event_type": "ssh_auth", "action": "login_attempt", "outcome": "success", "severity": "info"},
    {"event_type": "http_request", "action": "api_call", "outcome": "success", "severity": "info"},
    {"event_type": "process_exec", "action": "cron_job", "outcome": "success", "severity": "low"},
]

ATTACK_EVENTS = [
    {"event_type": "ssh_auth", "action": "login_attempt", "outcome": "failure", "severity": "medium", "username": "root"},
    {"event_type": "process_exec", "action": "privilege_escalation", "outcome": "blocked", "severity": "high", "username": "www-data"},
    {"event_type": "network_conn", "action": "data_exfiltration", "outcome": "failure", "severity": "critical", "username": "svc_backup"},
    {"event_type": "http_request", "action": "sql_injection", "outcome": "blocked", "severity": "high", "username": "anonymous"},
]

IPS = ["192.0.2.10", "198.51.100.24", "203.0.113.44", "198.51.100.99"]


def send_event(base_url: str, api_key: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/v1/events/ingest",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Operator-Key": api_key},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulate normalized security events.")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Backend base URL")
    parser.add_argument("--api-key", default="analyst-demo-key", help="Operator API key")
    parser.add_argument("--count", type=int, default=20, help="Number of events to send")
    parser.add_argument("--interval", type=float, default=0.5, help="Seconds between events")
    parser.add_argument("--scenario", choices=["mixed", "benign", "attack"], default="mixed")
    args = parser.parse_args()

    for idx in range(args.count):
        if args.scenario == "benign":
            template = random.choice(NORMAL_EVENTS)
        elif args.scenario == "attack":
            template = random.choice(ATTACK_EVENTS)
        else:
            template = random.choice(ATTACK_EVENTS if random.random() < 0.35 else NORMAL_EVENTS)

        payload = {
            **template,
            "source_ip": random.choice(IPS),
            "username": template.get("username") or f"user{random.randint(1, 6)}",
            "raw_payload": {"simulator": True, "seq": idx + 1},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        res = send_event(args.url, args.api_key, payload)
        print(
            f"[{idx + 1}/{args.count}] {payload['event_type']}:{payload['action']} "
            f"-> score={res['score']} malicious={res['is_malicious']} incident={res['incident_id']}"
        )
        if idx + 1 < args.count and args.interval > 0:
            time.sleep(args.interval)


if __name__ == "__main__":
    main()
