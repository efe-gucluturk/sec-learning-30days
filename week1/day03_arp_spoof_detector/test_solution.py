"""Tests for the ARP spoof detector (local text only, no network)."""

from solution import analyse, main, normalise_mac, parse_snapshot

LINUX = "? (192.168.1.1) at AA:BB:CC:DD:EE:FF [ether] on eth0\n"
WINDOWS = """Interface: 192.168.1.50 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
"""


def test_normalise_mac_formats():
    assert normalise_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalise_mac("a:b:c:d:e:f") == "0a:0b:0c:0d:0e:0f"


def test_parse_linux_line():
    assert parse_snapshot(LINUX) == {"192.168.1.1": "aa:bb:cc:dd:ee:ff"}


def test_parse_windows_skips_header_and_broadcast():
    assert parse_snapshot(WINDOWS) == {"192.168.1.1": "aa:bb:cc:dd:ee:ff"}


def test_parse_empty_and_garbage():
    assert parse_snapshot("") == {}
    assert parse_snapshot("hello world\n300.1.1.1 aa:bb:cc:dd:ee:ff") == {}


def test_mac_change_detected():
    a = {"10.0.0.1": "aa:aa:aa:aa:aa:aa"}
    b = {"10.0.0.1": "bb:bb:bb:bb:bb:bb"}
    findings = analyse([a, b])
    assert len(findings) == 1
    assert findings[0].kind == "CHANGED" and findings[0].snapshot == 2


def test_no_findings_when_stable():
    a = {"10.0.0.1": "aa:aa:aa:aa:aa:aa", "10.0.0.2": "bb:bb:bb:bb:bb:bb"}
    assert analyse([a, dict(a)]) == []


def test_duplicate_mac_detected():
    t = {"10.0.0.1": "aa:aa:aa:aa:aa:aa", "10.0.0.9": "aa:aa:aa:aa:aa:aa"}
    findings = analyse([t])
    assert [f.kind for f in findings] == ["DUPLICATE"]
    assert "10.0.0.1, 10.0.0.9" in findings[0].detail


def test_new_host_is_not_a_change():
    assert analyse([{"10.0.0.1": "aa:aa:aa:aa:aa:aa"}, {"10.0.0.2": "bb:bb:bb:bb:bb:bb"}]) == []


def test_cli_exit_codes(tmp_path, capsys):
    one = tmp_path / "1.txt"
    two = tmp_path / "2.txt"
    one.write_text(LINUX)
    two.write_text(LINUX.replace("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"))
    assert main([str(one), str(one)]) == 0
    assert main([str(one), str(two)]) == 1
    assert "CHANGED" in capsys.readouterr().out


def test_cli_missing_file(tmp_path):
    assert main([str(tmp_path / "nope.txt")]) == 2
