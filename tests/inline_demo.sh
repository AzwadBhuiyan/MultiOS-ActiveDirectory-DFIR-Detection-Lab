#!/usr/bin/env bash
# Rebuild two lab machines with Linux network namespaces, scan one from the other, and compare
# a passive Suricata sensor with an inline one. Same rules, same scan.
#
#   sudo bash tests/inline_demo.sh [file to append a summary to]
#
# Needs suricata, nmap, curl, iproute2 and ethtool. Everything it creates is removed at the end.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
summary=${1:-/dev/null}
attacker=192.168.58.10
target=192.168.58.30
ports=1-1000
sensor_pid=
web_pid=

stop() { # pid
  if [[ -n $1 ]]; then
    kill "$1" 2>/dev/null || true
    wait "$1" 2>/dev/null || true
  fi
}

cleanup() {
  stop "$sensor_pid"
  stop "$web_pid"
  ip netns del kali 2>/dev/null || true
  ip netns del lx01 2>/dev/null || true
  ip link del br-lab 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

no_offload() { # interface, then an optional prefix such as "ip netns exec kali"
  "${@:2}" ethtool -K "$1" rx off tx off tso off gso off gro off >/dev/null 2>&1 || true
}

make_machine() { # name, address
  ip netns add "$1"
  ip link add "$1-out" type veth peer name "$1-in"
  ip link set "$1-in" netns "$1" name eth0
  no_offload eth0 ip netns exec "$1"
  no_offload "$1-out"
  ip -n "$1" addr add "$2/24" dev eth0
  ip -n "$1" link set lo up
  ip -n "$1" link set eth0 up
  ip link set "$1-out" up
}

start_sensor() { # config file, then extra Suricata arguments
  rm -rf "$work/logs"
  mkdir "$work/logs"
  suricata -c "$1" -S "$root/rules/local.rules" -l "$work/logs" -k none "${@:2}" >"$work/sensor.txt" 2>&1 &
  sensor_pid=$!
  for _ in $(seq 60); do
    if grep -q "Engine started" "$work/sensor.txt"; then
      sleep 1
      return
    fi
    kill -0 "$sensor_pid" 2>/dev/null || break
    sleep 1
  done
  echo "Suricata did not start:" >&2
  cat "$work/sensor.txt" >&2
  exit 1
}

scan() { # prints: open closed filtered
  ip netns exec kali nmap -n -Pn -sS -T4 --max-retries 1 -p "$ports" -oX "$work/scan.xml" "$target" >"$work/nmap.txt" 2>&1
  python3 - "$work/scan.xml" <<'PY'
import collections, sys
import xml.etree.ElementTree as ET
found = collections.Counter()
for ports in ET.parse(sys.argv[1]).iter("ports"):
    for group in ports.iter("extraports"):
        found[group.get("state")] += int(group.get("count"))
    for port in ports.iter("port"):
        found[port.find("state").get("state")] += 1
print(found["open"], found["closed"], found["filtered"])
PY
}

web_page() { # HTTP status that an ordinary visitor gets
  ip netns exec kali curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$target/" || true
}

log_tag() { # the tag Suricata put on the scan alert
  sleep 2
  grep -m1 "1:1000003:" "$work/logs/fast.log" | grep -oE '\[w?Drop\]' || echo "none"
}

make_machine kali "$attacker"
make_machine lx01 "$target"
(cd "$work" && exec ip netns exec lx01 python3 -m http.server 80 >/dev/null 2>&1) &
web_pid=$!

echo "1. Passive sensor: listens on the switch, like the original lab"
ip link add br-lab type bridge
ip link set kali-out master br-lab
ip link set lx01-out master br-lab
ip link set br-lab up
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true
start_sensor "$root/configs/suricata/suricata-ids.yaml" --af-packet=br-lab
read -r p_open p_closed p_filtered < <(scan)
p_tag=$(log_tag)
sleep 11 # let the 10 second window of the scan rule pass
p_web=$(web_page)
stop "$sensor_pid"
sensor_pid=

echo "2. Inline sensor: every packet has to pass through it"
ip link set kali-out nomaster
ip link set lx01-out nomaster
ip link del br-lab
sed 's/enp0s8/kali-out/; s/enp0s9/lx01-out/' "$root/configs/suricata/suricata-ips.yaml" >"$work/inline.yaml"
start_sensor "$work/inline.yaml" --af-packet
read -r i_open i_closed i_filtered < <(scan)
i_tag=$(log_tag)
sleep 11
i_web=$(web_page)

{
  echo "### Port scan of LX01, 1,000 ports (Suricata $(suricata -V | grep -oE '[0-9]+\.[0-9.]+' | head -1))"
  echo
  echo "| Sensor | Ports shown as open | closed | filtered | Tag in fast.log | Web page afterwards |"
  echo "|---|---:|---:|---:|---|---|"
  echo "| Passive | $p_open | $p_closed | $p_filtered | \`$p_tag\` | HTTP $p_web |"
  echo "| Inline | $i_open | $i_closed | $i_filtered | \`$i_tag\` | HTTP $i_web |"
  echo
  echo "Closed means the target answered. Filtered means the probe never got an answer."
} | tee -a "$summary"

[[ $p_filtered -eq 0 && $p_tag == "[wDrop]" ]] || { echo "Unexpected passive result" >&2; exit 1; }
[[ $i_filtered -gt 500 && $i_tag == "[Drop]" ]] || { echo "Unexpected inline result" >&2; exit 1; }
[[ $p_web == 200 && $i_web == 200 ]] || { echo "Normal traffic was affected" >&2; exit 1; }
