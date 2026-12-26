#!/usr/bin/env python3
"""Write sample-data/flows.csv: one made-up day of traffic with two problems hidden in it.

Nothing here was captured from the lab. The data is generated from a fixed seed so that the
detector can be tested, and everyone gets the same file. Outside addresses come from the
ranges reserved for documentation (RFC 5737), so they belong to nobody.
"""

from pathlib import Path

import numpy as np
import pandas as pd

DAY = pd.Timestamp("2026-07-06T00:00:00", tz="Australia/Perth")
MACHINES = {"192.168.58.30": 260, "192.168.58.40": 340, "192.168.58.50": 420}  # flows a day
SITES = ["198.51.100.10", "198.51.100.23", "198.51.100.77", "192.168.58.40"]
WS01 = "192.168.58.50"
HOME_SERVER = "203.0.113.50"  # where the made-up malware reports to


def normal_day(rng):
    rows = []
    for machine, count in MACHINES.items():
        # busier in working hours, never completely silent
        hours = np.r_[rng.normal(13, 3, int(count * 0.75)), rng.uniform(0, 24, count - int(count * 0.75))]
        for hour in np.clip(hours, 0, 23.99):
            rows.append((hour * 3600, machine, rng.choice(SITES), 443, int(rng.lognormal(10, 1.1))))
    return rows


def theft(rng):
    """600 MB leaves WS01 in 20 uploads between 02:10 and 02:20."""
    return [(2 * 3600 + 600 + second, WS01, "198.51.100.200", 443, 30_000_000)
            for second in rng.uniform(0, 600, 20)]


def beacon(rng):
    """WS01 calls home about every 5 minutes for six hours, starting at 03:00."""
    return [(3 * 3600 + i * 300 + rng.normal(0, 4), WS01, HOME_SERVER, 8443, int(rng.integers(300, 420)))
            for i in range(72)]


def frame(rows):
    flows = pd.DataFrame(rows, columns=["seconds", "src_ip", "dest_ip", "dest_port", "bytes_out"])
    flows.insert(0, "timestamp", (DAY + pd.to_timedelta(flows.pop("seconds").round(3), unit="s")))
    return flows.sort_values("timestamp", ignore_index=True)


if __name__ == "__main__":
    generator = np.random.default_rng(58)
    data = frame(normal_day(generator) + theft(generator) + beacon(generator))
    data["timestamp"] = data["timestamp"].map(lambda t: t.isoformat(timespec="milliseconds"))
    target = Path(__file__).resolve().parent.parent / "sample-data" / "flows.csv"
    data.to_csv(target, index=False)
    print(f"wrote {len(data):,} flows to {target.name}")
