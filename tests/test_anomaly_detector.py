"""Check that the detector finds the two hidden problems and stays quiet on a normal day."""

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from anomaly_detector import beacons, load, volume_spikes  # noqa: E402
from make_sample_flows import HOME_SERVER, WS01, beacon, frame, normal_day, theft  # noqa: E402


@pytest.fixture(params=range(20))
def rng(request):
    return np.random.default_rng(request.param)


def test_normal_days_are_quiet(rng):
    flows = frame(normal_day(rng))
    assert volume_spikes(flows).empty
    assert beacons(flows).empty


def test_data_theft_is_found(rng):
    spikes = volume_spikes(frame(normal_day(rng) + theft(rng)))
    assert set(spikes["machine"]) == {WS01}
    assert spikes["time"].min() == pd.Timestamp("2026-07-06T02:10", tz="Australia/Perth")


def test_beacon_is_found(rng):
    found = beacons(frame(normal_day(rng) + beacon(rng)))
    assert list(found["destination"]) == [f"{HOME_SERVER}:8443"]
    assert found["every_seconds"].iloc[0] == pytest.approx(300, abs=5)


def test_expected_timers_can_be_allowed(rng):
    flows = frame(normal_day(rng) + beacon(rng))
    assert beacons(flows, allow=[f"{HOME_SERVER}:8443"]).empty


def test_first_hour_is_never_judged():
    """With no history there is no baseline, so nothing can be called unusual."""
    rows = [(i * 60, WS01, "198.51.100.10", 443, 50_000_000) for i in range(55)]
    assert volume_spikes(frame(rows)).empty


def test_reads_suricata_flow_events(tmp_path):
    events = [{"event_type": "alert"}] + [
        {"event_type": "flow", "src_ip": WS01, "dest_ip": HOME_SERVER, "dest_port": 8443,
         "flow": {"start": f"2026-07-06T03:{i:02d}:00.000000+0800", "bytes_toserver": 350}}
        for i in range(30)]
    path = tmp_path / "eve.json"
    path.write_text("\n".join(json.dumps(e) for e in events))
    flows = load(path)
    assert len(flows) == 30
    assert beacons(flows)["every_seconds"].iloc[0] == 60


def test_sample_file_holds_both_problems():
    flows = load(ROOT / "sample-data" / "flows.csv")
    assert set(volume_spikes(flows)["machine"]) == {WS01}
    assert list(beacons(flows)["destination"]) == [f"{HOME_SERVER}:8443"]
