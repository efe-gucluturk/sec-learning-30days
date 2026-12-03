"""Day 2: decode raw TCP and UDP headers and flag suspicious TCP flag combos.

Works purely on bytes you hand it (hex string, file or demo samples). Nothing is
sent or sniffed. Only analyse traffic you own or are allowed to inspect.
"""

from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass

TCP_MIN_LEN = 20
UDP_LEN = 8

# Flag bits in the low byte of the 13th/14th header bytes (RFC 9293, plus ECN).
FLAG_BITS = {
    "FIN": 0x01,
    "SYN": 0x02,
    "RST": 0x04,
    "PSH": 0x08,
    "ACK": 0x10,
    "URG": 0x20,
    "ECE": 0x40,
    "CWR": 0x80,
}

FLAG_MEANING = {
    "FIN": "sender has finished sending (graceful close)",
    "SYN": "synchronise sequence numbers (connection start)",
    "RST": "reset the connection abruptly",
    "PSH": "deliver data to the application immediately",
    "ACK": "acknowledgement field is valid",
    "URG": "urgent pointer is valid",
    "ECE": "ECN echo (congestion signalled)",
    "CWR": "congestion window reduced",
}


class HeaderError(ValueError):
    """Raised when bytes are too short or inconsistent to be a valid header."""


@dataclass(frozen=True)
class TcpHeader:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    header_len: int  # in bytes (data offset * 4)
    flags: int
    window: int
    checksum: int
    urgent: int

    @property
    def flag_names(self) -> list[str]:
        return [name for name, bit in FLAG_BITS.items() if self.flags & bit]


@dataclass(frozen=True)
class UdpHeader:
    src_port: int
    dst_port: int
    length: int
    checksum: int


def parse_tcp(data: bytes) -> TcpHeader:
    """Decode the fixed 20-byte TCP header, validating the data offset."""
    if len(data) < TCP_MIN_LEN:
        raise HeaderError(f"TCP header needs {TCP_MIN_LEN} bytes, got {len(data)}")
    sport, dport, seq, ack, off_flags, win, csum, urg = struct.unpack(
        "!HHIIHHHH", data[:TCP_MIN_LEN]
    )
    header_len = (off_flags >> 12) * 4
    if header_len < TCP_MIN_LEN:
        raise HeaderError(f"invalid TCP data offset ({header_len} bytes)")
    if header_len > len(data):
        raise HeaderError("TCP data offset points past the end of the data")
    return TcpHeader(sport, dport, seq, ack, header_len, off_flags & 0xFF, win, csum, urg)


def parse_udp(data: bytes) -> UdpHeader:
    """Decode the 8-byte UDP header; the length field must cover the header."""
    if len(data) < UDP_LEN:
        raise HeaderError(f"UDP header needs {UDP_LEN} bytes, got {len(data)}")
    sport, dport, length, csum = struct.unpack("!HHHH", data[:UDP_LEN])
    if length < UDP_LEN:
        raise HeaderError(f"invalid UDP length field ({length})")
    return UdpHeader(sport, dport, length, csum)


def analyze_flags(flags: int) -> list[str]:
    """Return human-readable warnings for odd TCP flag combinations."""
    control = flags & 0x3F  # the six classic flags
    warnings: list[str] = []
    if control == 0:
        warnings.append("NULL scan: no flags set (used to probe for open ports)")
    elif control == FLAG_BITS["FIN"]:
        warnings.append("FIN scan: lone FIN without an established connection")
    elif control == FLAG_BITS["FIN"] | FLAG_BITS["PSH"] | FLAG_BITS["URG"]:
        warnings.append("Xmas scan: FIN+PSH+URG all set")
    if flags & FLAG_BITS["SYN"] and flags & FLAG_BITS["FIN"]:
        warnings.append("SYN+FIN: contradictory flags, never legitimate")
    if flags & FLAG_BITS["SYN"] and flags & FLAG_BITS["RST"]:
        warnings.append("SYN+RST: contradictory flags, never legitimate")
    if flags & FLAG_BITS["FIN"] and flags & FLAG_BITS["RST"]:
        warnings.append("FIN+RST: unusual combination, possible evasion")
    return warnings


def describe_tcp(header: TcpHeader) -> str:
    names = header.flag_names
    lines = [
        f"TCP {header.src_port} -> {header.dst_port}",
        f"  seq={header.seq} ack={header.ack} window={header.window} "
        + f"header_len={header.header_len}",
        f"  flags: {','.join(names) or 'NONE'} (0x{header.flags:02x})",
    ]
    lines += [f"    {n}: {FLAG_MEANING[n]}" for n in names]
    lines += [f"  [!] {w}" for w in analyze_flags(header.flags)]
    return "\n".join(lines)


def describe_udp(header: UdpHeader) -> str:
    return (
        f"UDP {header.src_port} -> {header.dst_port}\n"
        f"  length={header.length} (payload {header.length - UDP_LEN} bytes)"
        f" checksum=0x{header.checksum:04x}"
    )


def build_tcp(sport: int, dport: int, flags: int, seq: int = 0, ack: int = 0) -> bytes:
    """Build a minimal TCP header; handy for demos and tests."""
    return struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 8192, 0, 0)


def demo_samples() -> dict[str, bytes]:
    """Generated sample headers, so the tool can be tried without any capture."""
    return {
        "SYN": build_tcp(40000, 80, FLAG_BITS["SYN"], seq=1000),
        "NULL": build_tcp(40001, 22, 0),
        "FIN": build_tcp(40002, 443, FLAG_BITS["FIN"]),
        "XMAS": build_tcp(40003, 25, 0x01 | 0x08 | 0x20),
        "UDP": struct.pack("!HHHH", 5353, 53, 20, 0xBEEF),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Decode TCP/UDP headers from raw bytes.")
    parser.add_argument("proto", choices=["tcp", "udp", "demo"], help="header type")
    parser.add_argument("--hex", help="header bytes as a hex string, e.g. 'c350 0050 ...'")
    parser.add_argument("--file", help="file containing the raw header bytes")
    args = parser.parse_args(argv)

    try:
        if args.proto == "demo":
            for name, raw in demo_samples().items():
                print(f"== {name}")
                print(describe_udp(parse_udp(raw)) if name == "UDP" else describe_tcp(parse_tcp(raw)))
            return 0
        if args.hex:
            raw = bytes.fromhex("".join(args.hex.split()))
        elif args.file:
            with open(args.file, "rb") as fh:
                raw = fh.read()
        else:
            parser.error("give --hex or --file")
        if args.proto == "tcp":
            print(describe_tcp(parse_tcp(raw)))
        else:
            print(describe_udp(parse_udp(raw)))
    except (HeaderError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
