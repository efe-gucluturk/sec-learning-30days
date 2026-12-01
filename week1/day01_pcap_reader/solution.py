"""Day 1: read a classic libpcap file and count packets per protocol and host.

Everything here works on a capture file that already exists on disk. Nothing is
sniffed or sent. Only analyse captures you own or are allowed to inspect.
"""

from __future__ import annotations

import argparse
import struct
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from typing import BinaryIO

# The first four bytes of the file tell us the byte order used by the writer.
# Both the microsecond (a1b2c3d4) and nanosecond (a1b23c4d) variants exist.
MAGIC_BYTE_ORDER = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

GLOBAL_HEADER_LEN = 24
RECORD_HEADER_LEN = 16
# A capture file is untrusted input, so never believe a huge length field.
MAX_RECORD_LEN = 262_144
LINKTYPE_ETHERNET = 1

ETHERNET_HEADER_LEN = 14
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_NAMES = {0x0806: "ARP", 0x86DD: "IPv6"}
VLAN_ETHERTYPES = {0x8100, 0x88A8}  # 802.1Q and 802.1ad tags
IP_PROTOCOL_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP"}


class PcapError(ValueError):
    """Raised when the file cannot be read as a supported pcap capture."""


@dataclass
class CaptureStats:
    """Counters collected while walking through one capture."""

    total_packets: int = 0
    protocols: Counter[str] = field(default_factory=Counter)
    sent: Counter[str] = field(default_factory=Counter)  # by source IP
    received: Counter[str] = field(default_factory=Counter)  # by destination IP
    warning: str | None = None  # set if the file ends or breaks part-way


def read_global_header(stream: BinaryIO) -> str:
    """Validate the 24-byte file header and return the struct byte-order char."""
    header = stream.read(GLOBAL_HEADER_LEN)
    magic = header[:4]
    if magic == PCAPNG_MAGIC:
        raise PcapError("this is a pcapng file; only classic pcap is supported")
    if len(header) < GLOBAL_HEADER_LEN:
        raise PcapError("file is too short to contain a pcap global header")
    if magic not in MAGIC_BYTE_ORDER:
        raise PcapError(f"unknown magic number: {magic.hex()}")

    order = MAGIC_BYTE_ORDER[magic]
    # Fields: major, minor, timezone offset, sigfigs, snaplen, link type.
    major, _, _, _, _, linktype = struct.unpack(order + "HHiIII", header[4:])
    if major != 2:
        raise PcapError(f"unsupported pcap major version: {major}")
    if linktype != LINKTYPE_ETHERNET:
        raise PcapError(f"unsupported link type {linktype}; only Ethernet (1)")
    return order


def iter_packets(stream: BinaryIO, order: str) -> Iterator[bytes]:
    """Yield the captured bytes of each record after the global header.

    Raises PcapError on a cut-off or implausible record. Packets yielded before
    that point are still valid.
    """
    number = 0
    while True:
        header = stream.read(RECORD_HEADER_LEN)
        if not header:
            return  # clean end of file
        number += 1
        if len(header) < RECORD_HEADER_LEN:
            raise PcapError(f"record {number}: truncated record header")

        # Fields: seconds, sub-seconds, captured length, original length.
        _, _, captured_len, _ = struct.unpack(order + "IIII", header)
        if captured_len > MAX_RECORD_LEN:
            raise PcapError(f"record {number}: implausible length {captured_len}")

        data = stream.read(captured_len)
        if len(data) < captured_len:
            raise PcapError(f"record {number}: truncated packet data")
        yield data


def parse_ethernet(frame: bytes) -> tuple[int, bytes] | None:
    """Return (ethertype, payload), skipping VLAN tags; None if too short."""
    if len(frame) < ETHERNET_HEADER_LEN:
        return None
    # Ethernet headers use network (big-endian) order, whatever the file uses.
    (ethertype,) = struct.unpack_from("!H", frame, 12)
    offset = ETHERNET_HEADER_LEN
    while ethertype in VLAN_ETHERTYPES:
        if len(frame) < offset + 4:
            return None
        # A VLAN tag adds 2 bytes of tag info, then the next EtherType.
        (ethertype,) = struct.unpack_from("!H", frame, offset + 2)
        offset += 4
    return ethertype, frame[offset:]


def parse_ipv4(packet: bytes) -> tuple[str, str, int] | None:
    """Return (source, destination, protocol number); None if malformed."""
    if len(packet) < 20:
        return None
    version, header_len = packet[0] >> 4, (packet[0] & 0x0F) * 4
    if version != 4 or header_len < 20 or len(packet) < header_len:
        return None
    # Skip the first 9 bytes, read protocol, skip checksum, read both addresses.
    protocol, source, destination = struct.unpack_from("!9xB2x4s4s", packet)
    return str(IPv4Address(source)), str(IPv4Address(destination)), protocol


def count_packet(frame: bytes, stats: CaptureStats) -> None:
    """Classify one Ethernet frame and update the counters."""
    stats.total_packets += 1
    ethernet = parse_ethernet(frame)
    if ethernet is None:
        stats.protocols["Malformed Ethernet"] += 1
        return

    ethertype, payload = ethernet
    if ethertype != ETHERTYPE_IPV4:
        # Values below 0x0600 are an 802.3 length field, not a protocol ID.
        if ethertype < 0x0600:
            name = "IEEE 802.3"
        else:
            name = ETHERTYPE_NAMES.get(ethertype, f"EtherType 0x{ethertype:04x}")
        stats.protocols[name] += 1
        return

    ipv4 = parse_ipv4(payload)
    if ipv4 is None:
        stats.protocols["Malformed IPv4"] += 1
        return

    source, destination, protocol = ipv4
    stats.protocols[IP_PROTOCOL_NAMES.get(protocol, f"IP protocol {protocol}")] += 1
    stats.sent[source] += 1
    stats.received[destination] += 1


def analyse(stream: BinaryIO) -> CaptureStats:
    """Analyse an open binary pcap stream, one packet at a time."""
    order = read_global_header(stream)  # a bad file header is fatal
    stats = CaptureStats()
    try:
        for frame in iter_packets(stream, order):
            count_packet(frame, stats)
    except PcapError as error:
        stats.warning = str(error)  # keep the partial results
    return stats


def format_report(stats: CaptureStats, top: int = 10) -> str:
    """Build a text report showing the protocols and the busiest hosts."""
    lines = [f"Total packets: {stats.total_packets}", "", "Protocols:"]
    for name, count in stats.protocols.most_common():
        lines.append(f"  {name:<20} {count:>8}")

    hosts = stats.sent + stats.received
    lines += ["", f"Top IPv4 hosts (up to {top}):"]
    lines.append(f"  {'Host':<15} {'Sent':>8} {'Received':>8}")
    # Busiest first; ties are sorted by address so the output is repeatable.
    ranked = sorted(hosts, key=lambda ip: (-hosts[ip], IPv4Address(ip)))
    for ip in ranked[:top]:
        lines.append(f"  {ip:<15} {stats.sent[ip]:>8} {stats.received[ip]:>8}")

    if stats.warning:
        lines += ["", f"WARNING: results are partial ({stats.warning})"]
    return "\n".join(lines)


def positive_int(text: str) -> int:
    """argparse type for whole numbers greater than zero."""
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point. Exit codes: 0 ok, 1 partial, 2 unreadable."""
    parser = argparse.ArgumentParser(
        description="Count packets per protocol and IPv4 host in a pcap file."
    )
    parser.add_argument("pcap_file", help="path to a classic libpcap capture")
    parser.add_argument(
        "--top", type=positive_int, default=10, help="hosts to show (default: 10)"
    )
    args = parser.parse_args(argv)

    try:
        with open(args.pcap_file, "rb") as stream:
            stats = analyse(stream)
    except (OSError, PcapError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    print(format_report(stats, args.top))
    return 1 if stats.warning else 0


if __name__ == "__main__":
    sys.exit(main())
