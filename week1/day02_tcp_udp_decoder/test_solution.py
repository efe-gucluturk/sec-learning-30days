import pytest
from solution import (
    FLAG_BITS,
    HeaderError,
    analyze_flags,
    build_tcp,
    demo_samples,
    main,
    parse_tcp,
    parse_udp,
)


def test_parse_tcp_fields():
    h = parse_tcp(build_tcp(12345, 80, FLAG_BITS["SYN"], seq=99, ack=7))
    assert (h.src_port, h.dst_port, h.seq, h.ack) == (12345, 80, 99, 7)
    assert h.flag_names == ["SYN"]
    assert h.header_len == 20


def test_parse_tcp_syn_ack_names():
    h = parse_tcp(build_tcp(1, 2, FLAG_BITS["SYN"] | FLAG_BITS["ACK"]))
    assert h.flag_names == ["SYN", "ACK"]


def test_tcp_too_short():
    with pytest.raises(HeaderError):
        parse_tcp(b"\x00" * 19)


def test_tcp_bad_data_offset_too_small():
    raw = bytearray(build_tcp(1, 2, 0))
    raw[12] = 0x20  # offset 2 words = 8 bytes
    with pytest.raises(HeaderError):
        parse_tcp(bytes(raw))


def test_tcp_data_offset_past_end():
    raw = bytearray(build_tcp(1, 2, 0))
    raw[12] = 0xF0  # 60-byte header but only 20 bytes supplied
    with pytest.raises(HeaderError):
        parse_tcp(bytes(raw))


def test_parse_udp():
    h = parse_udp(bytes.fromhex("14e90035001cabcd"))
    assert (h.src_port, h.dst_port, h.length, h.checksum) == (5353, 53, 28, 0xABCD)


def test_udp_errors():
    with pytest.raises(HeaderError):
        parse_udp(b"\x00" * 7)
    with pytest.raises(HeaderError):
        parse_udp(bytes.fromhex("0001000200040000"))  # length < 8


def test_null_fin_xmas_detected():
    assert "NULL" in analyze_flags(0)[0]
    assert "FIN scan" in analyze_flags(0x01)[0]
    assert "Xmas" in analyze_flags(0x29)[0]


def test_contradictory_flags():
    assert any("SYN+FIN" in w for w in analyze_flags(0x03))
    assert any("SYN+RST" in w for w in analyze_flags(0x06))


def test_normal_flags_are_clean():
    for flags in (0x02, 0x12, 0x10, 0x18, 0x11, 0x04):
        assert analyze_flags(flags) == []


def test_ecn_bits_do_not_hide_null_scan():
    assert analyze_flags(0xC0)  # only ECE/CWR set: still no control flags


def test_cli_hex_and_file(tmp_path, capsys):
    raw = build_tcp(1000, 22, 0)
    assert main(["tcp", "--hex", raw.hex()]) == 0
    assert "NULL scan" in capsys.readouterr().out
    p = tmp_path / "h.bin"
    p.write_bytes(demo_samples()["UDP"])
    assert main(["udp", "--file", str(p)]) == 0
    assert "5353 -> 53" in capsys.readouterr().out


def test_cli_errors(capsys):
    assert main(["tcp", "--hex", "zz"]) == 1
    assert main(["tcp", "--hex", "00"]) == 1
    assert main(["tcp", "--file", "does_not_exist.bin"]) == 1
    assert "error" in capsys.readouterr().err


def test_demo_runs(capsys):
    assert main(["demo"]) == 0
    assert "Xmas scan" in capsys.readouterr().out
