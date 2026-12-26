"""Cheap checks that catch typing mistakes in the configuration files."""

import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# From the Sysmon documentation: event filter names, and the ways a filter can compare values.
EVENTS = {"ProcessCreate", "FileCreateTime", "NetworkConnect", "ProcessTerminate", "DriverLoad", "ImageLoad",
          "CreateRemoteThread", "RawAccessRead", "ProcessAccess", "FileCreate", "RegistryEvent",
          "FileCreateStreamHash", "PipeEvent", "WmiEvent", "DnsQuery", "FileDelete", "ClipboardChange",
          "ProcessTampering", "FileDeleteDetected"}
CONDITIONS = {"is", "is any", "is not", "contains", "contains any", "contains all", "excludes", "excludes any",
              "excludes all", "begin with", "not begin with", "end with", "not end with", "less than",
              "more than", "image"}


def test_sysmon_config_uses_known_names():
    root = ET.parse(ROOT / "configs" / "sysmon" / "sysmonconfig.xml").getroot()
    assert root.tag == "Sysmon" and root.get("schemaversion")
    events = root.findall("./EventFiltering/RuleGroup/*")
    assert events
    for event in events:
        assert event.tag in EVENTS
        assert event.get("onmatch") in {"include", "exclude"}
        for condition in event:
            assert condition.get("condition") in CONDITIONS
            assert condition.text and condition.text.strip()


def test_rule_ids_are_unique():
    rules = [line for line in (ROOT / "rules" / "local.rules").read_text().splitlines()
             if line and not line.startswith("#")]
    ids = [line.split("sid:")[1].split(";")[0] for line in rules]
    assert len(ids) == len(set(ids)) == 2
