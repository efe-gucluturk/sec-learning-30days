# Day 1: Reading Packet Captures

A packet capture is a recording of the traffic seen at one point on a network. The classic libpcap format is simple: a 24-byte file header, followed by one 16-byte record header and the captured bytes for each packet. The magic number at the start shows which byte order the file header and record headers use. The network headers inside each packet are separate and use big-endian "network order". Each layer says what comes next: the Ethernet EtherType points to IPv4, and the IPv4 protocol field points to TCP, UDP or ICMP.

In SOC work, a capture is some of the most detailed evidence an analyst can get. After an alert, a first step is often to ask which protocols are present and which hosts are the busiest. Tools such as Wireshark (protocol hierarchy and endpoint statistics) and `tshark` answer this quickly. An unexpected protocol, a workstation sending far more packets than usual, or one host contacting many addresses can be a reason to look closer. None of these proves an attack, because backups, updates and monitoring tools can look the same. Comparing against what is normal for that network matters.

A capture file is also untrusted input. It may be damaged, cut off because the capture was stopped, or deliberately malformed, and packet analysers have had security bugs in their parsers. This script checks lengths before reading headers, rejects record sizes above 262,144 bytes and reads one packet at a time. If a record is broken, it keeps the earlier counts and clearly marks the report as partial. It stops there, because the position of the next record can no longer be trusted. Captures can also contain passwords and personal data, so they should be stored and shared carefully.

This version is limited. It reads only classic pcap with the Ethernet link type, not pcapng or other link types such as Linux "cooked" captures. IPv6 packets are counted, but their headers and hosts are not parsed, so the host table can miss important traffic. It does not decode TCP or UDP ports, verify checksums, check the IPv4 total length or reassemble fragments (each fragment counts as one packet). It also counts packets rather than bytes, so a large data transfer and a stream of tiny packets can look equally busy. Finally, IP addresses can be spoofed, and NAT can hide many devices behind one address, so an address alone does not identify who sent the traffic.

## Usage

```
python week1/day01_pcap_reader/solution.py capture.pcap --top 5
```

Exit codes are 0 for success, 1 for partial results from a damaged capture, and 2 for a file that cannot be read or for invalid arguments. Only analyse captures you own or have permission to inspect.
