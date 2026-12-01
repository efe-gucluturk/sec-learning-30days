"""Tests for the day 1 pcap reader. All captures are generated in memory."""

from __future__ import annotations

import io
import struct
from ipaddress import IPv4Address
from pathlib import Path

import pytest
from solution import (
    MAX_RECORD_LEN,
    CaptureStats,
    PcapError,
    analyse,
    format_report,
    main,
    parse_ethernet,
    parse_ipv4,
)


def global_header(
    order: str = "<", magic: int = 0xA1B2C3D4, linktype: int = 1, major: int = 2
) -> bytes:
    return struct.pack(order + "IHHiIII", magic, major, 4, 0, 0, 65535, linktype)


def record(frame: bytes, order: str = "<") -> bytes:
    return struct.pack(order + "IIII", 0, 0, len(frame), len(frame)) + frame


def ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return bytes(12) + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, protocol: int, options: bytes = b"") -> bytes:
    ihl = 5 + len(options) // 4
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x40 | ihl,
        0,
        ihl * 4,
        0,
        0,
        64,
        protocol,
        0,
        IPv4Address(src).packed,
        IPv4Address(dst).packed,
    )
    return header + options


def capture(*frames: bytes, order: str = "<", magic: int = 0xA1B2C3D4) -> io.BytesIO:
    records = b"".join(record(frame, order) for frame in frames)
    return io.BytesIO(global_header(order, magic) + records)


def test_counts_protocols_and_hosts() -> None:
    stats = analyse(
        capture(
            ethernet(ipv4("10.0.0.1", "10.0.0.2", 6)),
            ethernet(ipv4("10.0.0.2", "10.0.0.1", 6)),
            ethernet(ipv4("10.0.0.1", "8.8.8.8", 17)),
            ethernet(ipv4("10.0.0.1", "8.8.8.8", 1)),
        )
    )
    assert stats.total_packets == 4
    assert stats.protocols == {"TCP": 2, "UDP": 1, "ICMP": 1}
    assert stats.sent == {"10.0.0.1": 3, "10.0.0.2": 1}
    assert stats.received == {"10.0.0.2": 1, "10.0.0.1": 1, "8.8.8.8": 2}
    assert stats.warning is None


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("magic", [0xA1B2C3D4, 0xA1B23C4D])
def test_all_byte_orders_and_timestamp_formats(order: str, magic: int) -> None:
    frame = ethernet(ipv4("192.0.2.1", "192.0.2.2", 17))
    stats = analyse(capture(frame, order=order, magic=magic))
    assert stats.protocols == {"UDP": 1}


def test_header_only_capture_is_empty_not_an_error() -> None:
    stats = analyse(capture())
    assert stats.total_packets == 0
    assert stats.warning is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "too short"),
        (global_header()[:10], "too short"),
        (bytes(24), "unknown magic"),
        (b"\x0a\x0d\x0d\x0a" + bytes(24), "pcapng"),
        (global_header(linktype=101), "link type"),
        (global_header(major=9), "version"),
    ],
)
def test_rejects_bad_global_header(data: bytes, message: str) -> None:
    with pytest.raises(PcapError, match=message):
        analyse(io.BytesIO(data))


@pytest.mark.parametrize(
    ("tail", "message"),
    [
        (bytes(7), "truncated record header"),
        (record(bytes(40))[:-1], "truncated packet data"),
        (struct.pack("<IIII", 0, 0, MAX_RECORD_LEN + 1, 0), "implausible length"),
    ],
)
def test_damaged_record_keeps_earlier_results(tail: bytes, message: str) -> None:
    good = capture(ethernet(ipv4("10.0.0.1", "10.0.0.2", 6))).getvalue()
    stats = analyse(io.BytesIO(good + tail))
    assert stats.total_packets == 1
    assert stats.protocols == {"TCP": 1}
    assert stats.warning is not None
    assert message in stats.warning


def test_vlan_tags_are_skipped() -> None:
    inner = ipv4("10.1.1.1", "10.1.1.2", 6)
    # Outer 802.1ad tag, then an inner 802.1Q tag, then IPv4.
    tags = struct.pack("!HHHH", 10, 0x8100, 20, 0x0800)
    assert parse_ethernet(ethernet(tags + inner, 0x88A8)) == (0x0800, inner)


def test_short_frames_and_cut_vlan_tag_return_none() -> None:
    assert parse_ethernet(bytes(13)) is None
    assert parse_ethernet(ethernet(b"\x00\x01", 0x8100)) is None


def test_ipv4_options_are_accepted() -> None:
    packet = ipv4("172.16.0.1", "172.16.0.2", 6, options=bytes(4))
    assert parse_ipv4(packet) == ("172.16.0.1", "172.16.0.2", 6)


@pytest.mark.parametrize(
    "packet",
    [
        bytes(19),  # shorter than the minimum header
        b"\x65" + bytes(19),  # wrong IP version
        b"\x44" + bytes(19),  # header length below 20 bytes
        b"\x4f" + bytes(19),  # claims 60 bytes but only 20 captured
    ],
)
def test_malformed_ipv4_returns_none(packet: bytes) -> None:
    assert parse_ipv4(packet) is None


def test_non_ipv4_and_unknown_traffic_is_labelled() -> None:
    stats = analyse(
        capture(
            ethernet(bytes(28), 0x0806),
            ethernet(bytes(40), 0x86DD),
            ethernet(bytes(10), 0x88CC),
            ethernet(bytes(46), 46),  # 802.3 length field
            ethernet(ipv4("10.0.0.1", "10.0.0.2", 89)),
            ethernet(bytes(5)),  # IPv4 EtherType but too short
            bytes(6),  # not even a full Ethernet header
        )
    )
    assert stats.protocols == {
        "ARP": 1,
        "IPv6": 1,
        "EtherType 0x88cc": 1,
        "IEEE 802.3": 1,
        "IP protocol 89": 1,
        "Malformed IPv4": 1,
        "Malformed Ethernet": 1,
    }
    assert stats.total_packets == 7
    assert sum(stats.sent.values()) == 1


def test_report_ranks_hosts_and_honours_top() -> None:
    stats = CaptureStats(total_packets=3)
    stats.sent.update({"10.0.0.10": 1, "10.0.0.9": 1, "10.0.0.50": 5})
    report = format_report(stats, top=2)
    assert report.index("10.0.0.50") < report.index("10.0.0.9")
    assert "10.0.0.10" not in report  # ties sort numerically, so .9 wins


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = tmp_path / "good.pcap"
    good.write_bytes(capture(ethernet(ipv4("10.0.0.1", "10.0.0.2", 6))).getvalue())
    assert main([str(good)]) == 0
    assert "Total packets: 1" in capsys.readouterr().out

    partial = tmp_path / "partial.pcap"
    partial.write_bytes(good.read_bytes() + bytes(3))
    assert main([str(partial)]) == 1
    assert "WARNING" in capsys.readouterr().out

    assert main([str(tmp_path / "missing.pcap")]) == 2
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["0", "-1", "abc"])
def test_cli_rejects_invalid_top(value: str) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["unused.pcap", "--top", value])
    assert exit_info.value.code == 2
