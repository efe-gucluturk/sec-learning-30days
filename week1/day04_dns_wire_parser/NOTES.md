# Day 4 – DNS Wire-Format Builder & Parser

DNS is the internet's phone book, and almost every connection starts with a DNS lookup. On the wire, a DNS message is a compact binary format: a 12-byte header, then questions and resource records. Names are stored as length-prefixed labels, and to save space a name can be replaced by a two-byte *compression pointer* back to an earlier part of the message.

Understanding this format matters for security because DNS parsers have a long history of bugs. A pointer that points to itself, a label that runs past the end of the packet, or a wrong length field can crash or exploit a naive parser. This tool therefore checks every offset and caps the number of pointer jumps, which is how a safe parser should behave.

In SOC and blue-team work, DNS logs and packet captures are a rich source of evidence. Analysts look for malware command-and-control domains, DNS tunnelling (very long or high-entropy labels, many TXT queries), and fast-changing A records. Being able to read a raw response by hand helps when a tool shows something odd, and it explains what fields like TTL, CNAME chains and MX records really contain.

Limitations: this version only handles the common record types (A, AAAA, CNAME, NS, MX) and shows others as hex. It parses only the answer section (authority and additional records are ignored), does not handle EDNS, TCP framing or internationalised names, and does not validate that a response matches a query, so it cannot detect spoofing or cache poisoning on its own.
