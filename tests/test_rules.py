"""Replay small captures through the real Suricata engine and check which rules fire.

Run with:  python3 -m pytest tests/test_rules.py -v
Needs Suricata installed (sudo apt install suricata). Skipped if it is not.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from pcap_tools import ATTACKER, DC01, LX01, WS01, session, syn_scan, write_pcap

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "local.rules"
RULES_V1 = ROOT / "rules" / "local-v1.rules"
CONFIG = ROOT / "configs" / "suricata" / "suricata-ids.yaml"

SCAN, SSH = 1000003, 1000004

pytestmark = pytest.mark.skipif(shutil.which("suricata") is None, reason="Suricata is not installed")


@pytest.fixture
def replay(tmp_path):
    def run(packets, rules=RULES, inline=False):
        """Return (list of rule IDs that alerted, text of fast.log)."""
        capture, logs = tmp_path / "traffic.pcap", tmp_path / "logs"
        write_pcap(capture, packets)
        shutil.rmtree(logs, ignore_errors=True)
        logs.mkdir()
        command = ["suricata", "-c", str(CONFIG), "-S", str(rules), "-r", str(capture), "-l", str(logs)]
        if inline:
            command.append("--simulate-ips")
        done = subprocess.run(command, capture_output=True, text=True)
        assert done.returncode == 0, done.stdout + done.stderr
        lines = (logs / "eve.json").read_text().splitlines()
        events = [json.loads(line) for line in lines]
        alerts = [e["alert"]["signature_id"] for e in events if e["event_type"] == "alert"]
        return alerts, (logs / "fast.log").read_text()

    return run


def busy_web_page():
    """Someone on WS01 opening an internal page that loads 14 things: 14 connections in 7 seconds."""
    return [p for i in range(14) for p in session(WS01, DC01, 50000 + i, 443, start=i / 2, messages=2)]


def scan_without_ssh():
    """A small scan of 40 ports that never touches port 22."""
    return syn_scan(ATTACKER, LX01, range(1000, 1040))


def ssh_admin():
    """An admin with two long SSH sessions open."""
    return (session(WS01, LX01, 51000, 22, start=0, messages=60)
            + session(WS01, LX01, 51001, 22, start=5, messages=60))


def ssh_spray():
    """Fifteen SSH logins, one a second, each a complete short connection."""
    return [p for i in range(15) for p in session(ATTACKER, LX01, 52000 + i, 22, start=i, messages=2)]


def test_scan_is_detected(replay):
    alerts, _ = replay(syn_scan(ATTACKER, LX01, range(1, 201)))
    assert SCAN in alerts


def test_scan_gives_one_alert_not_hundreds(replay):
    alerts, _ = replay(syn_scan(ATTACKER, LX01, range(1, 201)))
    assert alerts.count(SCAN) == 1


def test_small_scan_stays_under_the_threshold(replay):
    alerts, _ = replay(syn_scan(ATTACKER, LX01, range(1, 41)))
    assert alerts == []


def test_ssh_spray_is_detected(replay):
    alerts, _ = replay(ssh_spray())
    assert set(alerts) == {SSH}


@pytest.mark.parametrize("traffic", [busy_web_page, ssh_admin])
def test_normal_use_is_quiet(replay, traffic):
    alerts, _ = replay(traffic())
    assert alerts == []


@pytest.mark.parametrize("traffic", [busy_web_page, scan_without_ssh])
def test_first_ssh_rule_fired_without_any_ssh(replay, traffic):
    """The first version had no port, so it counted connections to every service."""
    before, _ = replay(traffic(), rules=RULES_V1)
    after, _ = replay(traffic())
    assert SSH in before
    assert SSH not in after


def test_passive_sensor_only_would_have_dropped(replay):
    _, fast_log = replay(syn_scan(ATTACKER, LX01, range(1, 201)))
    assert "[wDrop]" in fast_log and "[Drop]" not in fast_log


def test_inline_sensor_really_drops(replay):
    _, fast_log = replay(syn_scan(ATTACKER, LX01, range(1, 201)), inline=True)
    assert "[Drop]" in fast_log and "[wDrop]" not in fast_log
