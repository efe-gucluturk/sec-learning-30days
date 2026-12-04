"""Day 4: DNS wire-format builder & parser (standard library only).

Builds DNS query packets and parses responses offline, including name
compression pointers and A / AAAA / CNAME / MX records. No network access.
"""
from __future__ import annotations

import argparse
import ipaddress
import struct
import sys
from dataclasses import dataclass

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
MAX_POINTER_JUMPS = 20  # guards against compression-pointer loops


class DNSError(ValueError):
    """Raised for malformed DNS messages."""


@dataclass
class Record:
    name: str
    rtype: str
    ttl: int
    data: str


def encode_name(name: str) -> bytes:
    """Encode a dotted name as length-prefixed labels ending in a zero byte."""
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            if name in ("", "."):
                break
            raise DNSError("empty label in name")
        raw = label.encode("ascii")
        if len(raw) > 63:
            raise DNSError("label longer than 63 bytes")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: str = "A", txid: int = 0x1234) -> bytes:
    """Build a standard recursive query with one question."""
    if qtype not in TYPES:
        raise DNSError(f"unsupported type {qtype}")
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)  # RD flag set
    return header + encode_name(name) + struct.pack("!HH", TYPES[qtype], 1)


def decode_name(msg: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) name. Returns (name, next_offset)."""
    labels: list[str] = []
    end = -1  # offset after the name in the *original* position
    jumps = 0
    while True:
        if offset >= len(msg):
            raise DNSError("name runs past end of message")
        length = msg[offset]
        if length & 0xC0 == 0xC0:  # compression pointer: 14-bit offset
            if offset + 1 >= len(msg):
                raise DNSError("truncated pointer")
            if end < 0:
                end = offset + 2
            jumps += 1
            if jumps > MAX_POINTER_JUMPS:
                raise DNSError("compression pointer loop")
            offset = ((length & 0x3F) << 8) | msg[offset + 1]
        elif length & 0xC0:
            raise DNSError("reserved label type")
        elif length == 0:
            return ".".join(labels), (end if end >= 0 else offset + 1)
        else:
            if offset + 1 + length > len(msg):
                raise DNSError("label runs past end of message")
            labels.append(msg[offset + 1:offset + 1 + length].decode("ascii", "replace"))
            offset += 1 + length


def _parse_rdata(msg: bytes, rtype: int, start: int, rdlen: int) -> str:
    rdata = msg[start:start + rdlen]
    if len(rdata) != rdlen:
        raise DNSError("truncated rdata")
    if rtype == TYPES["A"]:
        if rdlen != 4:
            raise DNSError("bad A length")
        return str(ipaddress.IPv4Address(rdata))
    if rtype == TYPES["AAAA"]:
        if rdlen != 16:
            raise DNSError("bad AAAA length")
        return str(ipaddress.IPv6Address(rdata))
    if rtype in (TYPES["CNAME"], TYPES["NS"]):
        return decode_name(msg, start)[0]
    if rtype == TYPES["MX"]:
        if rdlen < 3:
            raise DNSError("bad MX length")
        pref = struct.unpack("!H", rdata[:2])[0]
        return f"{pref} {decode_name(msg, start + 2)[0]}"
    return rdata.hex()  # unknown type: show raw bytes


def parse_response(msg: bytes) -> dict:
    """Parse a DNS message into header info, questions and answer records."""
    if len(msg) < 12:
        raise DNSError("message shorter than 12-byte header")
    txid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", msg[:12])
    off = 12
    questions = []
    for _ in range(qd):
        name, off = decode_name(msg, off)
        if off + 4 > len(msg):
            raise DNSError("truncated question")
        qtype, _qclass = struct.unpack("!HH", msg[off:off + 4])
        off += 4
        questions.append((name, TYPE_NAMES.get(qtype, str(qtype))))
    answers: list[Record] = []
    for _ in range(an):
        name, off = decode_name(msg, off)
        if off + 10 > len(msg):
            raise DNSError("truncated record header")
        rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        data = _parse_rdata(msg, rtype, off, rdlen)
        off += rdlen
        answers.append(Record(name, TYPE_NAMES.get(rtype, str(rtype)), ttl, data))
    return {"id": txid, "is_response": bool(flags & 0x8000),
            "rcode": flags & 0xF, "questions": questions, "answers": answers}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DNS wire-format builder & parser (offline)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("build", help="print a query packet as hex")
    q.add_argument("name")
    q.add_argument("--type", default="A", choices=sorted(TYPES))
    p = sub.add_parser("parse", help="parse a response from a binary file")
    p.add_argument("file")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "build":
            print(build_query(args.name, args.type).hex())
        else:
            with open(args.file, "rb") as fh:
                result = parse_response(fh.read())
            print(f"id=0x{result['id']:04x} response={result['is_response']} rcode={result['rcode']}")
            for qname, qtype in result["questions"]:
                print(f"Q {qname} {qtype}")
            for r in result["answers"]:
                print(f"A {r.name} {r.rtype} ttl={r.ttl} {r.data}")
    except (DNSError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
