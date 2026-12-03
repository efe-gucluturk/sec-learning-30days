# Day 3: ARP Table Spoofing Detector

ARP (Address Resolution Protocol) maps IPv4 addresses to MAC addresses on a local network. It has no authentication: any device can claim "192.168.1.1 is at this MAC", and others will usually believe it. In ARP spoofing (poisoning), an attacker sends such false replies so traffic meant for the gateway or another host flows through the attacker's machine. This enables man-in-the-middle attacks, sniffing and session hijacking.

This tool reads saved `arp -a` style output (Windows and Linux/macOS formats) and compares snapshots over time. It reports two signs of trouble: an IP whose MAC address changed between snapshots, and one MAC address that owns several IPs in the same snapshot. The second is what you often see when an attacker's machine impersonates the gateway and other hosts at once.

In SOC and blue-team work, the same idea appears as switch features (Dynamic ARP Inspection, port security), tools like arpwatch, and IDS rules such as Suricata or Zeek ARP alerts. Analysts triage "MAC flip" alerts by checking whether the change matches a known event: a replaced network card, DHCP lease change, VM migration or a failover pair. Unexplained flips on the default gateway deserve fast escalation.

Limitations: this version only sees what is in the snapshots, so a spoof that starts and ends between two snapshots is missed. It also produces false positives, because legitimate devices (routers with virtual IPs, hosts with several addresses, VMs sharing a host MAC) legitimately share or change MACs. There is no allow-list, no timestamps and no IPv6 (NDP) support.
