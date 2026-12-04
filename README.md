# sec-learning-30days

A 30-day Python security practice log, the follow-up to my 7-day [sec-learning-lab](https://github.com/efe-gucluturk/sec-learning-lab). I am a first-year Information Security Technology student working towards a junior SOC analyst role.

There is one exercise per day. Each one is a small, self-contained project of roughly 120-250 lines, mostly standard library, with a `pytest` test file and a short `NOTES.md` that explains the security idea behind it. The topics follow weekly themes and get harder each week:

- **Week 1:** Networking & Protocols
- **Week 2:** Log Analysis & Detection
- **Week 3:** Web Application Security (Defensive)
- **Week 4:** Applied Cryptography
- **Week 5:** Final Projects (days 29-30)

These are learning exercises. They may be simplified, and they should only be pointed at systems and data you own or have permission to test.

## Authorized & Educational Use Only / Yalnızca Yetkili ve Eğitim Amaçlı Kullanım

These exercises are for **authorized and educational use only**. Run them only against systems and data you own or have explicit written permission to test. The cryptography exercises are for learning and must not be used to protect real data. Provided under the MIT License (see `LICENSE`) without warranty; the author accepts no liability for misuse.

**Yalnızca Yetkili ve Eğitim Amaçlı Kullanım.** Bu proje yalnızca sahibi olduğunuz veya açık yazılı izin aldığınız sistemlerde ve verilerde, eğitim amacıyla kullanılmalıdır. Kriptografi alıştırmaları öğrenme amaçlıdır, gerçek verileri korumak için kullanılmamalıdır. İzinsiz kullanım 5237 sayılı Türk Ceza Kanunu m. 243–244 kapsamında suç oluşturabilir; yazar kötüye kullanımdan sorumlu tutulamaz.

## Layout

```
weekN/dayNN_<topic>/
    solution.py        # the exercise
    test_solution.py   # pytest tests (no real network access)
    NOTES.md           # the security concept in a few paragraphs
curriculum.json        # the list of exercises and their status
run_session.ps1        # runs the next pending exercise
```

## Running an exercise

```
pip install pytest ruff
ruff check week1/day01_pcap_reader
pytest week1/day01_pcap_reader
```

## Progress

| # | Week | Folder | Exercise | Status |
|---|------|--------|----------|--------|
| 1 | 1 | `week1/day01_pcap_reader` | PCAP File Reader & Protocol Counter | Completed |
| 2 | 1 | `week1/day02_tcp_udp_decoder` | TCP/UDP Header Decoder & Flag Analyzer | Completed |
| 3 | 1 | `week1/day03_arp_spoof_detector` | ARP Table Spoofing Detector | Completed |
| 4 | 1 | `week1/day04_dns_wire_parser` | DNS Wire-Format Builder & Parser | Completed |
| 5 | 1 | `week1/day05_flow_aggregator` | Network Flow Aggregator & Top Talkers | Pending |
| 6 | 1 | `week1/day06_firewall_simulator` | Firewall Rule Simulator & Shadow Detector | Pending |
| 7 | 1 | `week1/day07_network_triage_report` | Week-1 Capstone: Network Triage Report | Pending |
| 8 | 2 | `week2/day08_log_normalizer` | Multi-Format Log Normalizer | Pending |
| 9 | 2 | `week2/day09_bruteforce_window` | Sliding-Window Brute-Force Detector | Pending |
| 10 | 2 | `week2/day10_json_rule_engine` | Mini Detection Rule Engine | Pending |
| 11 | 2 | `week2/day11_anomaly_baseline` | Statistical Anomaly Detector | Pending |
| 12 | 2 | `week2/day12_windows_logon_analyzer` | Windows Logon Event Analyzer | Pending |
| 13 | 2 | `week2/day13_impossible_travel` | Impossible Travel Detector | Pending |
| 14 | 2 | `week2/day14_detection_pipeline` | Week-2 Capstone: Mini Detection Pipeline | Pending |
| 15 | 3 | `week3/day15_csp_grader` | Security Header & CSP Policy Grader | Pending |
| 16 | 3 | `week3/day16_jwt_inspector` | JWT Inspector & Validator | Pending |
| 17 | 3 | `week3/day17_output_encoder` | Context-Aware Output Encoding Library | Pending |
| 18 | 3 | `week3/day18_csrf_tokens` | CSRF Token Generator & Validator | Pending |
| 19 | 3 | `week3/day19_rate_limiter` | Rate Limiter Algorithms | Pending |
| 20 | 3 | `week3/day20_sqli_fix_demo` | SQL Injection: Vulnerable vs Fixed | Pending |
| 21 | 3 | `week3/day21_http_request_auditor` | Week-3 Capstone: HTTP Request Auditor | Pending |
| 22 | 4 | `week4/day22_password_hashing` | Password Hashing Lab | Pending |
| 23 | 4 | `week4/day23_hmac_integrity` | HMAC Message Authentication & Tamper Detection | Pending |
| 24 | 4 | `week4/day24_vigenere_breaker` | Vigenere Cipher Breaker | Pending |
| 25 | 4 | `week4/day25_rsa_from_scratch` | Textbook RSA From Scratch | Pending |
| 26 | 4 | `week4/day26_diffie_hellman_mitm` | Diffie-Hellman Exchange & MITM Simulation | Pending |
| 27 | 4 | `week4/day27_encrypt_then_mac` | Encrypt-then-MAC File Protector | Pending |
| 28 | 4 | `week4/day28_merkle_integrity` | Merkle Tree File Integrity Checker | Pending |
| 29 | 5 | `week5/day29_secret_scanner` | Final Project 1: Local Secret Scanner | Pending |
| 30 | 5 | `week5/day30_host_baseline_drift` | Final Project 2: Host Baseline & Drift Report | Pending |
