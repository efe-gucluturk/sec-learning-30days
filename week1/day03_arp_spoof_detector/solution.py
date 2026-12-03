"""Day 3: detect possible ARP spoofing from ``arp -a`` style snapshots.

Reads text snapshots you already saved (nothing is sent or scanned). It tracks
IP -> MAC mappings across snapshots and reports:

* CHANGED   - an IP address now has a different MAC than before
* DUPLICATE - one MAC address claims several IPs in the same snapshot

Both can be signs of ARP spoofing, but also of DHCP, VMs or failover, so treat
findings as leads to investigate, not proof.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

# Matches Windows ("192.168.1.1  aa-bb-cc-dd-ee-ff  dynamic") and
# Linux/macOS ("? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0").
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
MAC_RE = re.compile(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b")

# MACs that are not real host addresses and should be ignored.
IGNORED_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}

Snapshot = dict[str, str]  # ip -> normalised mac


@dataclass(frozen=True)
class Finding:
    """One suspicious observation."""

    kind: str  # "CHANGED" or "DUPLICATE"
    detail: str
    snapshot: int  # 1-based index of the snapshot where it was seen

    def __str__(self) -> str:
        return f"[snapshot {self.snapshot}] {self.kind}: {self.detail}"


def normalise_mac(mac: str) -> str:
    """Return a MAC as lower-case, zero-padded, colon separated."""
    parts = re.split(r"[:-]", mac.strip().lower())
    return ":".join(p.zfill(2) for p in parts)


def valid_ip(ip: str) -> bool:
    """True if every octet is 0-255."""
    return all(0 <= int(o) <= 255 for o in ip.split("."))


def parse_snapshot(text: str) -> Snapshot:
    """Extract ip -> mac pairs from one ARP table dump; skip junk lines."""
    table: Snapshot = {}
    for line in text.splitlines():
        ip_m, mac_m = IP_RE.search(line), MAC_RE.search(line)
        if not ip_m or not mac_m or not valid_ip(ip_m.group(1)):
            continue
        mac = normalise_mac(mac_m.group(1))
        if mac in IGNORED_MACS:
            continue
        table[ip_m.group(1)] = mac
    return table


def find_duplicates(table: Snapshot, index: int) -> list[Finding]:
    """Report MACs that appear for more than one IP in a single snapshot."""
    by_mac: dict[str, list[str]] = {}
    for ip, mac in table.items():
        by_mac.setdefault(mac, []).append(ip)
    return [
        Finding("DUPLICATE", f"{mac} claims {', '.join(sorted(ips))}", index)
        for mac, ips in sorted(by_mac.items())
        if len(ips) > 1
    ]


def analyse(snapshots: list[Snapshot]) -> list[Finding]:
    """Compare snapshots in order and collect all findings."""
    findings: list[Finding] = []
    known: Snapshot = {}  # last MAC seen for each IP
    for index, table in enumerate(snapshots, start=1):
        for ip, mac in sorted(table.items()):
            old = known.get(ip)
            if old is not None and old != mac:
                findings.append(Finding("CHANGED", f"{ip} moved {old} -> {mac}", index))
            known[ip] = mac
        findings.extend(find_duplicates(table, index))
    return findings


def load_snapshots(paths: list[Path]) -> list[Snapshot]:
    """Read each file as one snapshot (oldest first)."""
    return [parse_snapshot(p.read_text(encoding="utf-8", errors="replace")) for p in paths]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect ARP spoofing signs in saved ARP table snapshots.")
    parser.add_argument("files", nargs="+", type=Path, help="snapshot files, oldest first")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        snapshots = load_snapshots(args.files)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = analyse(snapshots)
    for finding in findings:
        print(finding)
    if not findings:
        print("No suspicious ARP changes found.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
