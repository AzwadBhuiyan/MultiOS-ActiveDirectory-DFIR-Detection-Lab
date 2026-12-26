#!/usr/bin/env python3
"""Find unusual network behaviour in flow records, without signatures.

    python3 scripts/anomaly_detector.py sample-data/flows.csv
    python3 scripts/anomaly_detector.py /var/log/suricata/eve.json

Two checks:

1. Volume spikes. Outbound bytes per machine are added up in 5-minute steps. Each step is
   compared with the average of the 60 minutes before it. A machine that suddenly sends far
   more than its own recent normal is reported (possible data theft).
2. Beacons. Malware often calls home on a timer. Connections from one machine to one
   destination that repeat at almost exactly the same interval are reported.

Input is either a CSV with the columns timestamp, src_ip, dest_ip, dest_port, bytes_out,
or a Suricata eve.json file with flow events.
"""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

COLUMNS = ["timestamp", "src_ip", "dest_ip", "dest_port", "bytes_out"]
TIMEZONE = "Australia/Perth"  # every machine in the lab runs on Perth time


def load(path):
    path = Path(path)
    if path.suffix == ".json":
        rows = []
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                event = json.loads(line)
                if event.get("event_type") == "flow":
                    rows.append((event["flow"]["start"], event["src_ip"], event["dest_ip"],
                                 event.get("dest_port", 0), event["flow"]["bytes_toserver"]))
        flows = pd.DataFrame(rows, columns=COLUMNS)
    else:
        flows = pd.read_csv(path)
    missing = [c for c in COLUMNS if c not in flows]
    if missing:
        raise SystemExit(f"{path} has no column named: {', '.join(missing)}")
    flows["timestamp"] = pd.to_datetime(flows["timestamp"], utc=True).dt.tz_convert(TIMEZONE)
    return flows.sort_values("timestamp", ignore_index=True)


def volume_spikes(flows, step="5min", window="60min", sigma=4.0, floor=5_000_000):
    """Steps where a machine sent far more than its own average over the previous hour.

    sigma  how many standard deviations above the average counts as unusual
    floor  ignore anything smaller than this many bytes, so that a quiet machine
           opening one web page is not reported
    """
    steps = int(pd.Timedelta(window) / pd.Timedelta(step))
    found = []
    for machine, group in flows.groupby("src_ip"):
        sent = group.set_index("timestamp")["bytes_out"].resample(step).sum()
        # shift(1) keeps the current step out of its own baseline
        past = sent.shift(1).rolling(steps, min_periods=steps)
        average, spread = past.mean(), past.std()
        unusual = (sent > average + sigma * spread) & (sent > floor)
        for when in sent.index[unusual]:
            found.append({"machine": machine, "time": when, "bytes_out": int(sent[when]),
                          "average_before": int(average[when])})
    return pd.DataFrame(found, columns=["machine", "time", "bytes_out", "average_before"])


def beacons(flows, min_count=12, min_period=10.0, max_jitter=0.10, allow=()):
    """Machine and destination pairs that connect on a steady timer.

    Jitter is the typical distance from the usual interval, as a share of that interval.
    People are irregular (jitter near 1). Timers are not (jitter near 0).
    allow  destinations that are known to be regular, such as a time server ("ip:port")
    """
    found = []
    for (machine, dest, port), group in flows.groupby(["src_ip", "dest_ip", "dest_port"]):
        if len(group) < min_count or f"{dest}:{port}" in allow:
            continue
        gaps = group["timestamp"].diff().dt.total_seconds().to_numpy()[1:]
        period = float(np.median(gaps))
        if period < min_period:
            continue
        jitter = float(np.median(np.abs(gaps - period)) / period)
        if jitter <= max_jitter:
            found.append({"machine": machine, "destination": f"{dest}:{port}", "connections": len(group),
                          "every_seconds": round(period, 1), "jitter": round(jitter, 3)})
    return pd.DataFrame(found, columns=["machine", "destination", "connections", "every_seconds", "jitter"])


def main():
    parser = argparse.ArgumentParser(description="Find unusual network behaviour in flow records.")
    parser.add_argument("file", help="flow CSV or Suricata eve.json")
    parser.add_argument("--allow", nargs="*", default=[], metavar="IP:PORT",
                        help="destinations that are expected to be regular")
    args = parser.parse_args()

    flows = load(args.file)
    print(f"{len(flows):,} flows from {flows['src_ip'].nunique()} machines\n")
    for title, table in (("Volume spikes", volume_spikes(flows)),
                         ("Beacons", beacons(flows, allow=args.allow))):
        print(title)
        print(table.to_string(index=False) if len(table) else "  none")
        print()


if __name__ == "__main__":
    main()
