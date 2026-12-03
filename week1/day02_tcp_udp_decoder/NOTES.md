# Day 2: TCP/UDP Header Decoder & Flag Analyzer

TCP and UDP headers sit just after the IP header and carry the ports that say which service a packet talks to. TCP also has a set of one-bit flags (SYN, ACK, FIN, RST, PSH, URG and the ECN pair) that drive the connection lifecycle. A normal conversation uses a small, predictable set of flag combinations, such as SYN, SYN+ACK, ACK, PSH+ACK and FIN+ACK. UDP is far simpler: just ports, a length and a checksum, with no connection state.

Port scanners abuse the gaps in that predictability. A NULL scan sends no flags, a FIN scan sends a lone FIN, and an Xmas scan sets FIN, PSH and URG ("lit up like a Christmas tree"). Per the RFC, a closed port answers with RST and an open port stays silent, so the attacker learns which ports are open without completing a handshake. Combinations like SYN+FIN are never legitimate and are often used to probe or evade simple filters.

In SOC work, this logic appears in IDS rules (Snort and Suricata flag checks), firewall logs, and Wireshark or Zeek analysis during triage. An analyst who sees one source hitting many ports with NULL or Xmas flags can quickly call it reconnaissance and decide whether to block or escalate. Knowing the header layout also helps when reading raw hex in alerts.

Limitations: this version looks at one header at a time, so it cannot tell that a lone FIN is suspicious only because no connection exists, and it can't correlate many packets into a scan. It also ignores TCP options, checksum validation, IP-level parsing and fragmentation, and some stacks (notably Windows) respond differently to these scans, so the heuristics are hints rather than proof.
