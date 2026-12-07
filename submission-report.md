# Submission Report

- Submission generated at 12/07/2026 at 05:58:37

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

# P4: Packet Capture and Analysis

- Name: Adnan Maksic
- Email: adnan.maksic06@gmail.com
- Class: CS525

## Overview

myapp reads a pcap file and walks each frame down the stack: Ethernet, then
ARP or IPv4, then TCP or UDP. It prints one line per frame and a summary of
the TCP and UDP flows. It verifies the IPv4 header checksum and the TCP/UDP
checksums over the pseudo header.

    ./build/release/myapp day-in-the-life.pcap
    ./build/release/myapp -s day-in-the-life.pcap
    ./build/release/myapp malformed.pcap | diff - malformed.txt

Exit codes: "0" whole capture read (also no arguments, which prints the
usage), "1" bad command line, "2" file can't be read or isn't a well formed
pcap file.

## Design

The code is split into three layers in lab.h.

1. pcap reader: pcap_open and pcap_next work on a buffer already in memory
   and never touch a file. The magic number decides the byte order, and every
   header field is built a byte at a time with shifts. A record's caplen is
   checked against the bytes left in the file before anything is read.
2. Header parsers: one function each for Ethernet, ARP, IPv4, TCP and UDP.
   Each takes a pointer and a length, fills in a struct, and reports when the
   header doesn't fit or isn't legal. This layer also has the Internet
   checksum and the address/flag formatting. No I/O and no allocation.
3. Decoding and reporting: decode_frame walks one frame through the parsers
   and builds its line, the flow table counts flows in both directions, and
   report_run runs the whole capture and writes to a FILE *.

main.c just parses the command line with getopt, reads the file into memory
and calls report_run.

The point of the split is testing. Since nothing below main.c does file I/O,
every malformed header is a test with a byte array, and the report is tested
by pointing it at a tmpfile(). There are 58 tests and lab.c has 100% line
and branch coverage. The only exclusion is the realloc failure in the flow
table.

## Wireshark

I checked against tshark 4.6.0, which is Wireshark's command line version
with the same dissectors (Conversations, checksum validation on, relative
sequence numbers off).

| Flow | Packets (mine / Wireshark) | Bytes (mine / Wireshark) |
| --- | --- | --- |
| UDP 0.0.0.0:68 <> 255.255.255.255:67 | 2 / 2 | 684 / 684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68 | 2 / 2 | 684 / 684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53 | 2 / 2 | 164 / 164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80 | 13 / 13 | 4403 / 4403 |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1 / 1 | 82 / 82 |

I also compared every TCP and UDP field (ports, raw seq/ack, window, length,
checksum status) for all 20 TCP/UDP frames in day-in-the-life.pcap and
snaplen.pcap, and they were all identical. Wireshark only flags frame 15's
checksum ("should be 0xf56c"), same as mine. In snaplen.pcap, frame 15 shows
a frame length of 1514, a capture length of 96 and "Packet size limited
during capture", and its checksum is unverified, which matches my
cksum=partial.

### Disagreements

The counts matched the first time, so there was no parser bug to fix. A few
things looked like disagreements at first:

- Wireshark shows relative sequence numbers by default. With them off, the
  numbers match mine.
- Wireshark shows a calculated window of 268800 for the server. That's the
  raw 1050 times the window scale of 256. I print the raw field.
- Frame 24 has the probe's UDP header quoted inside the ICMP error, so a
  field dump shows UDP ports for it. Neither Wireshark nor my program counts
  it as a UDP flow.

### Questions

**Why do the first DHCP messages come from 0.0.0.0 and go to 255.255.255.255?**
In frames 1 and 3 the laptop doesn't have an address yet, that's what it's
asking for, so it uses 0.0.0.0. It also doesn't know where the DHCP server
is, so it broadcasts to everyone on the LAN. The server's replies in frames
2 and 4 are broadcast too, since the laptop can't take unicast at an address
it hasn't accepted yet.

**The ARP request is 42 bytes and the reply is 60. Why?**
Both are 14 bytes of Ethernet and 28 bytes of ARP. The request (frame 6) was
sent by the laptop and captured before the network card padded it to the 60
byte minimum. The reply (frame 7) came in over the wire, so it was already
padded with 18 bytes.

**Which frame has a bad checksum, and what did TCP do about it?**
Frame 15, the first 1460 byte segment of the HTTP response. The laptop
dropped it without saying anything. When frame 16 arrived after the gap, the
laptop sent a duplicate ACK in frame 17 still asking for byte 2215467234,
with a SACK block for frame 16. One duplicate ACK isn't enough for fast
retransmit, so the server waited for its timer and resent the segment in
frame 18, about 230 ms later. Frame 19 then ACKs everything through 2215469350.

**What is frame 24, and what made the router send it?**
Frame 24 is an ICMP Time Exceeded (type 11, code 0) from the router
68.85.2.1. Frame 23 is a traceroute probe, a UDP datagram to port 33434 with
a TTL of 1 (and 8 bytes of IP options, so the UDP header starts at byte 28).
The router decremented the TTL to 0, dropped the probe and sent this back,
which is how traceroute finds the first hop.

## Known Bugs or Issues

None known. "make leak" / "make leak-test" are clean.

## Experience

The parsing itself wasn't hard. Most of the work was figuring out which
length to trust, since the frame length, the IPv4 total length and the
captured length all disagree on padded and truncated frames. Building test
frames byte by byte and breaking one field at a time made each malformed
case a short test.

---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs525-p4/cs525-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs525-p4/cs525-p4'
make[1]: Entering directory '/home/runner/work/cs525-p4/cs525-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs525-p4/cs525-p4'
make[1]: Entering directory '/home/runner/work/cs525-p4/cs525-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs525-p4/cs525-p4'
make[1]: Entering directory '/home/runner/work/cs525-p4/cs525-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs525-p4/cs525-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:1290:test_read_byte_order:PASS
tests/lab-test.c:1291:test_pcap_open_little_endian:PASS
tests/lab-test.c:1292:test_pcap_open_big_endian:PASS
tests/lab-test.c:1293:test_pcap_records_both_byte_orders:PASS
tests/lab-test.c:1294:test_pcap_open_cut_inside_file_header:PASS
tests/lab-test.c:1295:test_pcap_open_rejects_pcapng:PASS
tests/lab-test.c:1296:test_pcap_open_rejects_bad_headers:PASS
tests/lab-test.c:1297:test_pcap_next_cut_inside_record_header:PASS
tests/lab-test.c:1298:test_pcap_next_cut_inside_record_data:PASS
tests/lab-test.c:1299:test_pcap_next_huge_caplen_does_not_wrap:PASS
tests/lab-test.c:1300:test_pcap_next_caplen_more_than_origlen:PASS
tests/lab-test.c:1301:test_pcap_strerror:PASS
tests/lab-test.c:1302:test_eth_parse:PASS
tests/lab-test.c:1303:test_arp_parse:PASS
tests/lab-test.c:1304:test_arp_parse_rejects_non_ipv4_over_ethernet:PASS
tests/lab-test.c:1305:test_ipv4_parse:PASS
tests/lab-test.c:1306:test_ipv4_parse_known_checksum:PASS
tests/lab-test.c:1307:test_ipv4_parse_with_options:PASS
tests/lab-test.c:1308:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1309:test_tcp_parse:PASS
tests/lab-test.c:1310:test_tcp_parse_malformed:PASS
tests/lab-test.c:1311:test_udp_parse:PASS
tests/lab-test.c:1312:test_udp_parse_malformed:PASS
tests/lab-test.c:1313:test_inet_checksum_rfc1071:PASS
tests/lab-test.c:1314:test_inet_checksum_odd_length:PASS
tests/lab-test.c:1315:test_inet_checksum_carries_more_than_once:PASS
tests/lab-test.c:1316:test_transport_checksum:PASS
tests/lab-test.c:1317:test_mac_format:PASS
tests/lab-test.c:1318:test_ip_format:PASS
tests/lab-test.c:1319:test_tcp_flags_format:PASS
tests/lab-test.c:1320:test_decode_ethernet:PASS
tests/lab-test.c:1321:test_decode_arp:PASS
tests/lab-test.c:1322:test_decode_arp_malformed:PASS
tests/lab-test.c:1323:test_decode_tcp:PASS
tests/lab-test.c:1324:test_decode_tcp_bad_checksum:PASS
tests/lab-test.c:1325:test_decode_tcp_with_ip_and_tcp_options:PASS
tests/lab-test.c:1326:test_decode_tcp_with_padding:PASS
tests/lab-test.c:1327:test_decode_tcp_cut_by_snaplen:PASS
tests/lab-test.c:1328:test_decode_tcp_malformed:PASS
tests/lab-test.c:1329:test_decode_udp:PASS
tests/lab-test.c:1330:test_decode_udp_with_options_and_padding:PASS
tests/lab-test.c:1331:test_decode_udp_cut_by_snaplen:PASS
tests/lab-test.c:1332:test_decode_udp_malformed:PASS
tests/lab-test.c:1333:test_decode_ipv4_malformed:PASS
tests/lab-test.c:1334:test_decode_ipv4_bad_header_checksum:PASS
tests/lab-test.c:1335:test_decode_ipv4_fragments:PASS
tests/lab-test.c:1336:test_decode_ipv4_other_protocol:PASS
tests/lab-test.c:1337:test_flow_table_both_directions:PASS
tests/lab-test.c:1338:test_flow_table_keys_must_match_exactly:PASS
tests/lab-test.c:1339:test_flow_table_grows_and_keeps_order:PASS
tests/lab-test.c:1340:test_flow_table_print:PASS
tests/lab-test.c:1341:test_format_time:PASS
tests/lab-test.c:1342:test_report_run_whole_capture:PASS
tests/lab-test.c:1343:test_report_run_summary_only:PASS
tests/lab-test.c:1344:test_report_run_empty_capture:PASS
tests/lab-test.c:1345:test_report_run_truncated_capture:PASS
tests/lab-test.c:1346:test_report_run_bad_file_header:PASS
tests/lab-test.c:1347:test_report_run_malformed_frames_do_not_stop_it:PASS

-----------------------
58 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:1290:test_read_byte_order:PASS
tests/lab-test.c:1291:test_pcap_open_little_endian:PASS
tests/lab-test.c:1292:test_pcap_open_big_endian:PASS
tests/lab-test.c:1293:test_pcap_records_both_byte_orders:PASS
tests/lab-test.c:1294:test_pcap_open_cut_inside_file_header:PASS
tests/lab-test.c:1295:test_pcap_open_rejects_pcapng:PASS
tests/lab-test.c:1296:test_pcap_open_rejects_bad_headers:PASS
tests/lab-test.c:1297:test_pcap_next_cut_inside_record_header:PASS
tests/lab-test.c:1298:test_pcap_next_cut_inside_record_data:PASS
tests/lab-test.c:1299:test_pcap_next_huge_caplen_does_not_wrap:PASS
tests/lab-test.c:1300:test_pcap_next_caplen_more_than_origlen:PASS
tests/lab-test.c:1301:test_pcap_strerror:PASS
tests/lab-test.c:1302:test_eth_parse:PASS
tests/lab-test.c:1303:test_arp_parse:PASS
tests/lab-test.c:1304:test_arp_parse_rejects_non_ipv4_over_ethernet:PASS
tests/lab-test.c:1305:test_ipv4_parse:PASS
tests/lab-test.c:1306:test_ipv4_parse_known_checksum:PASS
tests/lab-test.c:1307:test_ipv4_parse_with_options:PASS
tests/lab-test.c:1308:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1309:test_tcp_parse:PASS
tests/lab-test.c:1310:test_tcp_parse_malformed:PASS
tests/lab-test.c:1311:test_udp_parse:PASS
tests/lab-test.c:1312:test_udp_parse_malformed:PASS
tests/lab-test.c:1313:test_inet_checksum_rfc1071:PASS
tests/lab-test.c:1314:test_inet_checksum_odd_length:PASS
tests/lab-test.c:1315:test_inet_checksum_carries_more_than_once:PASS
tests/lab-test.c:1316:test_transport_checksum:PASS
tests/lab-test.c:1317:test_mac_format:PASS
tests/lab-test.c:1318:test_ip_format:PASS
tests/lab-test.c:1319:test_tcp_flags_format:PASS
tests/lab-test.c:1320:test_decode_ethernet:PASS
tests/lab-test.c:1321:test_decode_arp:PASS
tests/lab-test.c:1322:test_decode_arp_malformed:PASS
tests/lab-test.c:1323:test_decode_tcp:PASS
tests/lab-test.c:1324:test_decode_tcp_bad_checksum:PASS
tests/lab-test.c:1325:test_decode_tcp_with_ip_and_tcp_options:PASS
tests/lab-test.c:1326:test_decode_tcp_with_padding:PASS
tests/lab-test.c:1327:test_decode_tcp_cut_by_snaplen:PASS
tests/lab-test.c:1328:test_decode_tcp_malformed:PASS
tests/lab-test.c:1329:test_decode_udp:PASS
tests/lab-test.c:1330:test_decode_udp_with_options_and_padding:PASS
tests/lab-test.c:1331:test_decode_udp_cut_by_snaplen:PASS
tests/lab-test.c:1332:test_decode_udp_malformed:PASS
tests/lab-test.c:1333:test_decode_ipv4_malformed:PASS
tests/lab-test.c:1334:test_decode_ipv4_bad_header_checksum:PASS
tests/lab-test.c:1335:test_decode_ipv4_fragments:PASS
tests/lab-test.c:1336:test_decode_ipv4_other_protocol:PASS
tests/lab-test.c:1337:test_flow_table_both_directions:PASS
tests/lab-test.c:1338:test_flow_table_keys_must_match_exactly:PASS
tests/lab-test.c:1339:test_flow_table_grows_and_keeps_order:PASS
tests/lab-test.c:1340:test_flow_table_print:PASS
tests/lab-test.c:1341:test_format_time:PASS
tests/lab-test.c:1342:test_report_run_whole_capture:PASS
tests/lab-test.c:1343:test_report_run_summary_only:PASS
tests/lab-test.c:1344:test_report_run_empty_capture:PASS
tests/lab-test.c:1345:test_report_run_truncated_capture:PASS
tests/lab-test.c:1346:test_report_run_bad_file_header:PASS
tests/lab-test.c:1347:test_report_run_malformed_frames_do_not_stop_it:PASS

-----------------------
58 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      365      365   100%
------------------------------------------------------------------------------
TOTAL                                          365      365   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:1290:test_read_byte_order:PASS
tests/lab-test.c:1291:test_pcap_open_little_endian:PASS
tests/lab-test.c:1292:test_pcap_open_big_endian:PASS
tests/lab-test.c:1293:test_pcap_records_both_byte_orders:PASS
tests/lab-test.c:1294:test_pcap_open_cut_inside_file_header:PASS
tests/lab-test.c:1295:test_pcap_open_rejects_pcapng:PASS
tests/lab-test.c:1296:test_pcap_open_rejects_bad_headers:PASS
tests/lab-test.c:1297:test_pcap_next_cut_inside_record_header:PASS
tests/lab-test.c:1298:test_pcap_next_cut_inside_record_data:PASS
tests/lab-test.c:1299:test_pcap_next_huge_caplen_does_not_wrap:PASS
tests/lab-test.c:1300:test_pcap_next_caplen_more_than_origlen:PASS
tests/lab-test.c:1301:test_pcap_strerror:PASS
tests/lab-test.c:1302:test_eth_parse:PASS
tests/lab-test.c:1303:test_arp_parse:PASS
tests/lab-test.c:1304:test_arp_parse_rejects_non_ipv4_over_ethernet:PASS
tests/lab-test.c:1305:test_ipv4_parse:PASS
tests/lab-test.c:1306:test_ipv4_parse_known_checksum:PASS
tests/lab-test.c:1307:test_ipv4_parse_with_options:PASS
tests/lab-test.c:1308:test_ipv4_parse_malformed:PASS
tests/lab-test.c:1309:test_tcp_parse:PASS
tests/lab-test.c:1310:test_tcp_parse_malformed:PASS
tests/lab-test.c:1311:test_udp_parse:PASS
tests/lab-test.c:1312:test_udp_parse_malformed:PASS
tests/lab-test.c:1313:test_inet_checksum_rfc1071:PASS
tests/lab-test.c:1314:test_inet_checksum_odd_length:PASS
tests/lab-test.c:1315:test_inet_checksum_carries_more_than_once:PASS
tests/lab-test.c:1316:test_transport_checksum:PASS
tests/lab-test.c:1317:test_mac_format:PASS
tests/lab-test.c:1318:test_ip_format:PASS
tests/lab-test.c:1319:test_tcp_flags_format:PASS
tests/lab-test.c:1320:test_decode_ethernet:PASS
tests/lab-test.c:1321:test_decode_arp:PASS
tests/lab-test.c:1322:test_decode_arp_malformed:PASS
tests/lab-test.c:1323:test_decode_tcp:PASS
tests/lab-test.c:1324:test_decode_tcp_bad_checksum:PASS
tests/lab-test.c:1325:test_decode_tcp_with_ip_and_tcp_options:PASS
tests/lab-test.c:1326:test_decode_tcp_with_padding:PASS
tests/lab-test.c:1327:test_decode_tcp_cut_by_snaplen:PASS
tests/lab-test.c:1328:test_decode_tcp_malformed:PASS
tests/lab-test.c:1329:test_decode_udp:PASS
tests/lab-test.c:1330:test_decode_udp_with_options_and_padding:PASS
tests/lab-test.c:1331:test_decode_udp_cut_by_snaplen:PASS
tests/lab-test.c:1332:test_decode_udp_malformed:PASS
tests/lab-test.c:1333:test_decode_ipv4_malformed:PASS
tests/lab-test.c:1334:test_decode_ipv4_bad_header_checksum:PASS
tests/lab-test.c:1335:test_decode_ipv4_fragments:PASS
tests/lab-test.c:1336:test_decode_ipv4_other_protocol:PASS
tests/lab-test.c:1337:test_flow_table_both_directions:PASS
tests/lab-test.c:1338:test_flow_table_keys_must_match_exactly:PASS
tests/lab-test.c:1339:test_flow_table_grows_and_keeps_order:PASS
tests/lab-test.c:1340:test_flow_table_print:PASS
tests/lab-test.c:1341:test_format_time:PASS
tests/lab-test.c:1342:test_report_run_whole_capture:PASS
tests/lab-test.c:1343:test_report_run_summary_only:PASS
tests/lab-test.c:1344:test_report_run_empty_capture:PASS
tests/lab-test.c:1345:test_report_run_truncated_capture:PASS
tests/lab-test.c:1346:test_report_run_bad_file_header:PASS
tests/lab-test.c:1347:test_report_run_malformed_frames_do_not_stop_it:PASS

-----------------------
58 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

#include "lab.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------
 * Byte order helpers
 * --------------------------------------------------------------------- */

uint16_t read_be16(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[0] << 8) | (unsigned)p[1]);
}

uint32_t read_be32(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
         (uint32_t)p[3];
}

uint16_t read_le16(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[1] << 8) | (unsigned)p[0]);
}

uint32_t read_le32(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) |
         (uint32_t)p[0];
}

/* ------------------------------------------------------------------------
 * Layer 1 - The pcap reader
 * --------------------------------------------------------------------- */

static uint16_t pcap_u16(const pcap_reader_t *r, const uint8_t *p)
{
  return r->big_endian ? read_be16(p) : read_le16(p);
}

static uint32_t pcap_u32(const pcap_reader_t *r, const uint8_t *p)
{
  return r->big_endian ? read_be32(p) : read_le32(p);
}

pcap_status_t pcap_open(pcap_reader_t *r, const uint8_t *data, size_t len)
{
  memset(r, 0, sizeof *r);
  r->data = data;
  r->len = len;

  /* A pcapng file starts with its Section Header Block type, 0x0a0d0d0a,
   * which reads the same in both byte orders. */
  if (len >= 4 && data[0] == 0x0a && data[1] == 0x0d && data[2] == 0x0d && data[3] == 0x0a) {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HEADER_LEN) {
    return PCAP_ERR_SHORT_HEADER;
  }
  if (read_le32(data) == PCAP_MAGIC) {
    r->big_endian = false;
  } else if (read_be32(data) == PCAP_MAGIC) {
    r->big_endian = true;
  } else {
    return PCAP_ERR_MAGIC;
  }

  r->version_major = pcap_u16(r, data + 4);
  r->version_minor = pcap_u16(r, data + 6);
  r->snaplen = pcap_u32(r, data + 16);
  r->linktype = pcap_u32(r, data + 20);
  if (r->version_major != 2) {
    return PCAP_ERR_VERSION;
  }
  if (r->linktype != PCAP_LINKTYPE_ETHERNET) {
    return PCAP_ERR_LINKTYPE;
  }
  r->offset = PCAP_FILE_HEADER_LEN;
  return PCAP_OK;
}

pcap_status_t pcap_next(pcap_reader_t *r, pcap_record_t *rec)
{
  size_t left = r->len - r->offset;
  if (left == 0) {
    return PCAP_END;
  }
  if (left < PCAP_RECORD_HEADER_LEN) {
    return PCAP_ERR_RECORD_HEADER;
  }

  const uint8_t *h = r->data + r->offset;
  uint32_t caplen = pcap_u32(r, h + 8);
  uint32_t origlen = pcap_u32(r, h + 12);
  if (caplen > origlen) {
    return PCAP_ERR_CAPLEN;
  }
  /* Compare against what is left rather than adding to the offset, so a huge
   * caplen cannot wrap around. */
  if (caplen > left - PCAP_RECORD_HEADER_LEN) {
    return PCAP_ERR_RECORD_DATA;
  }

  rec->ts_sec = pcap_u32(r, h);
  rec->ts_usec = pcap_u32(r, h + 4);
  rec->caplen = caplen;
  rec->origlen = origlen;
  rec->data = h + PCAP_RECORD_HEADER_LEN;
  r->offset += PCAP_RECORD_HEADER_LEN + (size_t)caplen;
  r->frames++;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status_t status)
{
  switch (status) {
  case PCAP_OK:
    return "no error";
  case PCAP_END:
    return "end of file";
  case PCAP_ERR_SHORT_HEADER:
    return "file is shorter than the 24 byte pcap file header";
  case PCAP_ERR_PCAPNG:
    return "this is a pcapng file, not a pcap file (save it as Wireshark/tcpdump/... - pcap)";
  case PCAP_ERR_MAGIC:
    return "bad magic number, not a pcap file";
  case PCAP_ERR_VERSION:
    return "unsupported pcap major version (expected 2)";
  case PCAP_ERR_LINKTYPE:
    return "unsupported link type (expected 1, Ethernet)";
  case PCAP_ERR_RECORD_HEADER:
    return "record header runs past the end of the file";
  case PCAP_ERR_RECORD_DATA:
    return "record data runs past the end of the file";
  case PCAP_ERR_CAPLEN:
    return "record captured length is more than its original length";
  }
  return "unknown error";
}

/* ------------------------------------------------------------------------
 * Layer 2 - The header parsers
 * --------------------------------------------------------------------- */

parse_status_t eth_parse(const uint8_t *p, size_t len, eth_hdr_t *out)
{
  if (len < ETH_HDR_LEN) {
    return PARSE_SHORT;
  }
  memcpy(out->dst, p, ETH_ALEN);
  memcpy(out->src, p + 6, ETH_ALEN);
  out->ethertype = read_be16(p + 12);
  return PARSE_OK;
}

parse_status_t arp_parse(const uint8_t *p, size_t len, arp_pkt_t *out)
{
  if (len < ARP_LEN) {
    return PARSE_SHORT;
  }
  out->htype = read_be16(p);
  out->ptype = read_be16(p + 2);
  out->hlen = p[4];
  out->plen = p[5];
  out->op = read_be16(p + 6);
  memcpy(out->sha, p + 8, ETH_ALEN);
  out->spa = read_be32(p + 14);
  memcpy(out->tha, p + 18, ETH_ALEN);
  out->tpa = read_be32(p + 24);
  if (out->htype != 1 || out->ptype != ETHERTYPE_IPV4 || out->hlen != 6 || out->plen != 4) {
    return PARSE_INVALID;
  }
  return PARSE_OK;
}

parse_status_t ipv4_parse(const uint8_t *p, size_t len, bool truncated, ipv4_hdr_t *out)
{
  if (len < IPV4_MIN_HDR_LEN) {
    return PARSE_SHORT;
  }
  out->version = (uint8_t)(p[0] >> 4);
  out->ihl = (uint8_t)(p[0] & 0x0f);
  if (out->version != 4 || out->ihl < 5) {
    return PARSE_INVALID;
  }
  out->hdr_len = (size_t)out->ihl * 4;
  if (out->hdr_len > len) {
    return PARSE_SHORT;
  }
  out->total_len = read_be16(p + 2);
  if (out->total_len < out->hdr_len) {
    return PARSE_INVALID;
  }
  if (out->total_len > len && !truncated) {
    return PARSE_INVALID;
  }

  uint16_t frag = read_be16(p + 6);
  out->tos = p[1];
  out->id = read_be16(p + 4);
  out->flags = (uint8_t)(frag >> 13);
  out->frag_offset = (uint16_t)(frag & 0x1fff);
  out->ttl = p[8];
  out->proto = p[9];
  out->checksum = read_be16(p + 10);
  out->src = read_be32(p + 12);
  out->dst = read_be32(p + 16);
  out->checksum_ok = inet_checksum(p, out->hdr_len) == 0;
  return PARSE_OK;
}

parse_status_t tcp_parse(const uint8_t *p, size_t len, tcp_hdr_t *out)
{
  if (len < TCP_MIN_HDR_LEN) {
    return PARSE_SHORT;
  }
  out->data_offset = (uint8_t)(p[12] >> 4);
  if (out->data_offset < 5) {
    return PARSE_INVALID;
  }
  out->hdr_len = (size_t)out->data_offset * 4;
  if (out->hdr_len > len) {
    return PARSE_SHORT;
  }
  out->src_port = read_be16(p);
  out->dst_port = read_be16(p + 2);
  out->seq = read_be32(p + 4);
  out->ack = read_be32(p + 8);
  out->flags = p[13];
  out->window = read_be16(p + 14);
  out->checksum = read_be16(p + 16);
  out->urgent = read_be16(p + 18);
  return PARSE_OK;
}

parse_status_t udp_parse(const uint8_t *p, size_t len, size_t ip_payload_len, udp_hdr_t *out)
{
  if (len < UDP_HDR_LEN) {
    return PARSE_SHORT;
  }
  out->src_port = read_be16(p);
  out->dst_port = read_be16(p + 2);
  out->length = read_be16(p + 4);
  out->checksum = read_be16(p + 6);
  if (out->length < UDP_HDR_LEN || out->length > ip_payload_len) {
    return PARSE_INVALID;
  }
  return PARSE_OK;
}

uint64_t inet_sum(const uint8_t *p, size_t len, uint64_t sum)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2) {
    sum += read_be16(p + i);
  }
  if (i < len) {
    sum += (uint64_t)p[i] << 8;
  }
  return sum;
}

uint16_t inet_fold(uint64_t sum)
{
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

uint16_t inet_checksum(const uint8_t *p, size_t len)
{
  return inet_fold(inet_sum(p, len, 0));
}

uint16_t transport_checksum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg,
                            size_t len)
{
  uint8_t pseudo[12] = {
      (uint8_t)(src >> 24), (uint8_t)(src >> 16), (uint8_t)(src >> 8), (uint8_t)src,
      (uint8_t)(dst >> 24), (uint8_t)(dst >> 16), (uint8_t)(dst >> 8), (uint8_t)dst,
      0,                    proto,                (uint8_t)(len >> 8),  (uint8_t)len,
  };
  return inet_fold(inet_sum(seg, len, inet_sum(pseudo, sizeof pseudo, 0)));
}

void mac_format(const uint8_t mac[ETH_ALEN], char out[MAC_STR_LEN])
{
  snprintf(out, MAC_STR_LEN, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3],
           mac[4], mac[5]);
}

void ip_format(uint32_t addr, char out[IP_STR_LEN])
{
  snprintf(out, IP_STR_LEN, "%u.%u.%u.%u", (unsigned)(addr >> 24), (unsigned)(addr >> 16) & 0xffu,
           (unsigned)(addr >> 8) & 0xffu, (unsigned)addr & 0xffu);
}

void tcp_flags_format(uint8_t flags, char out[TCP_FLAGS_STR_LEN])
{
  static const struct {
    uint8_t bit;
    char letter;
  } order[] = {{TCP_FIN, 'F'}, {TCP_SYN, 'S'}, {TCP_RST, 'R'}, {TCP_PSH, 'P'},
               {TCP_URG, 'U'}, {TCP_ECE, 'E'}, {TCP_CWR, 'W'}};

  if (flags == 0) {
    strcpy(out, "none");
    return;
  }
  size_t n = 0;
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++) {
    if (flags & order[i].bit) {
      out[n++] = order[i].letter;
    }
  }
  if (flags & TCP_ACK) {
    out[n++] = '.';
  }
  out[n] = '\0';
}

/* ------------------------------------------------------------------------
 * Layer 3 - Decoding and reporting
 * --------------------------------------------------------------------- */

static void decode_arp(const uint8_t *p, size_t len, frame_info_t *info)
{
  arp_pkt_t arp;
  if (arp_parse(p, len, &arp) != PARSE_OK) {
    snprintf(info->desc, DESC_LEN, "malformed ARP");
    return;
  }

  char spa[IP_STR_LEN];
  char tpa[IP_STR_LEN];
  char sha[MAC_STR_LEN];
  ip_format(arp.spa, spa);
  ip_format(arp.tpa, tpa);
  mac_format(arp.sha, sha);
  if (arp.op == ARP_OP_REQUEST) {
    snprintf(info->desc, DESC_LEN, "ARP request who-has %s tell %s", tpa, spa);
  } else if (arp.op == ARP_OP_REPLY) {
    snprintf(info->desc, DESC_LEN, "ARP reply %s is-at %s", spa, sha);
  } else {
    snprintf(info->desc, DESC_LEN, "ARP op=%u", (unsigned)arp.op);
  }
}

/** The checksum status of a TCP or UDP segment. */
static const char *cksum_status(const ipv4_hdr_t *ip, const uint8_t *seg, size_t avail,
                                size_t seg_len)
{
  if (avail < seg_len) {
    return "partial";
  }
  return transport_checksum(ip->src, ip->dst, ip->proto, seg, seg_len) == 0 ? "ok" : "bad";
}

static void decode_tcp(const ipv4_hdr_t *ip, const uint8_t *seg, size_t avail, size_t seg_len,
                       frame_info_t *info)
{
  tcp_hdr_t tcp;
  if (tcp_parse(seg, avail, &tcp) != PARSE_OK) {
    snprintf(info->desc, DESC_LEN, "malformed TCP");
    return;
  }

  char src[IP_STR_LEN];
  char dst[IP_STR_LEN];
  char flags[TCP_FLAGS_STR_LEN];
  ip_format(ip->src, src);
  ip_format(ip->dst, dst);
  tcp_flags_format(tcp.flags, flags);
  snprintf(info->desc, DESC_LEN,
           "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u len=%zu cksum=%s", src,
           (unsigned)tcp.src_port, dst, (unsigned)tcp.dst_port, flags, tcp.seq, tcp.ack,
           (unsigned)tcp.window, seg_len - tcp.hdr_len, cksum_status(ip, seg, avail, seg_len));
  info->has_flow = true;
  info->key.proto = IP_PROTO_TCP;
  info->key.src = ip->src;
  info->key.src_port = tcp.src_port;
  info->key.dst = ip->dst;
  info->key.dst_port = tcp.dst_port;
}

static void decode_udp(const ipv4_hdr_t *ip, const uint8_t *seg, size_t avail, size_t seg_len,
                       frame_info_t *info)
{
  udp_hdr_t udp;
  if (udp_parse(seg, avail, seg_len, &udp) != PARSE_OK) {
    snprintf(info->desc, DESC_LEN, "malformed UDP");
    return;
  }

  char src[IP_STR_LEN];
  char dst[IP_STR_LEN];
  ip_format(ip->src, src);
  ip_format(ip->dst, dst);
  /* A zero checksum field means the sender did not compute one. The UDP
   * checksum covers the UDP length, not the whole IPv4 payload. */
  const char *status = udp.checksum == 0 ? "none" : cksum_status(ip, seg, avail, udp.length);
  snprintf(info->desc, DESC_LEN, "UDP %s:%u > %s:%u len=%u cksum=%s", src,
           (unsigned)udp.src_port, dst, (unsigned)udp.dst_port,
           (unsigned)udp.length - UDP_HDR_LEN, status);
  info->has_flow = true;
  info->key.proto = IP_PROTO_UDP;
  info->key.src = ip->src;
  info->key.src_port = udp.src_port;
  info->key.dst = ip->dst;
  info->key.dst_port = udp.dst_port;
}

static void decode_ipv4(const uint8_t *p, size_t len, bool truncated, frame_info_t *info)
{
  ipv4_hdr_t ip;
  if (ipv4_parse(p, len, truncated, &ip) != PARSE_OK) {
    snprintf(info->desc, DESC_LEN, "malformed IPv4");
    return;
  }

  char src[IP_STR_LEN];
  char dst[IP_STR_LEN];
  ip_format(ip.src, src);
  ip_format(ip.dst, dst);
  if (!ip.checksum_ok) {
    snprintf(info->desc, DESC_LEN, "IPv4 %s > %s proto=%u bad-header-cksum", src, dst,
             (unsigned)ip.proto);
    return;
  }
  if ((ip.flags & IPV4_FLAG_MF) || ip.frag_offset != 0) {
    snprintf(info->desc, DESC_LEN, "IPv4 %s > %s proto=%u fragment", src, dst,
             (unsigned)ip.proto);
    return;
  }

  /* Bytes past the total length are Ethernet padding. When the snaplen cut
   * the frame short, fewer than the total length were kept. */
  size_t kept = ip.total_len < len ? ip.total_len : len;
  const uint8_t *seg = p + ip.hdr_len;
  size_t avail = kept - ip.hdr_len;
  size_t seg_len = (size_t)ip.total_len - ip.hdr_len;

  switch (ip.proto) {
  case IP_PROTO_TCP:
    decode_tcp(&ip, seg, avail, seg_len, info);
    break;
  case IP_PROTO_UDP:
    decode_udp(&ip, seg, avail, seg_len, info);
    break;
  default:
    snprintf(info->desc, DESC_LEN, "IPv4 %s > %s proto=%u", src, dst, (unsigned)ip.proto);
    break;
  }
}

void decode_frame(const uint8_t *frame, size_t caplen, size_t origlen, frame_info_t *info)
{
  memset(info, 0, sizeof *info);

  eth_hdr_t eth;
  if (eth_parse(frame, caplen, &eth) != PARSE_OK) {
    snprintf(info->desc, DESC_LEN, "malformed Ethernet");
    return;
  }

  const uint8_t *p = frame + ETH_HDR_LEN;
  size_t len = caplen - ETH_HDR_LEN;
  switch (eth.ethertype) {
  case ETHERTYPE_ARP:
    decode_arp(p, len, info);
    break;
  case ETHERTYPE_IPV4:
    decode_ipv4(p, len, caplen < origlen, info);
    break;
  default:
    snprintf(info->desc, DESC_LEN, "Ethernet type=0x%04x", (unsigned)eth.ethertype);
    break;
  }
}

void flow_table_init(flow_table_t *t)
{
  t->flows = NULL;
  t->count = 0;
  t->capacity = 0;
}

static bool same_endpoints(const flow_key_t *a, const flow_key_t *b)
{
  if (a->proto != b->proto) {
    return false;
  }
  bool forward = a->src == b->src && a->src_port == b->src_port && a->dst == b->dst &&
                 a->dst_port == b->dst_port;
  bool reverse = a->src == b->dst && a->src_port == b->dst_port && a->dst == b->src &&
                 a->dst_port == b->src_port;
  return forward || reverse;
}

const flow_t *flow_table_find(const flow_table_t *t, const flow_key_t *key)
{
  for (size_t i = 0; i < t->count; i++) {
    if (same_endpoints(&t->flows[i].key, key)) {
      return &t->flows[i];
    }
  }
  return NULL;
}

bool flow_table_add(flow_table_t *t, const flow_key_t *key, size_t origlen)
{
  flow_t *flow = (flow_t *)flow_table_find(t, key);
  if (flow == NULL) {
    if (t->count == t->capacity) {
      size_t capacity = t->capacity == 0 ? 8 : t->capacity * 2;
      flow_t *flows = realloc(t->flows, capacity * sizeof *flows);
      if (flows == NULL) { // GCOVR_EXCL_START
        return false;
      } // GCOVR_EXCL_STOP
      t->flows = flows;
      t->capacity = capacity;
    }
    flow = &t->flows[t->count++];
    flow->key = *key;
    flow->packets = 0;
    flow->bytes = 0;
  }
  flow->packets++;
  flow->bytes += origlen;
  return true;
}

void flow_table_print(const flow_table_t *t, FILE *out)
{
  for (size_t i = 0; i < t->count; i++) {
    const flow_t *f = &t->flows[i];
    char a[IP_STR_LEN];
    char b[IP_STR_LEN];
    ip_format(f->key.src, a);
    ip_format(f->key.dst, b);
    fprintf(out, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
            f->key.proto == IP_PROTO_TCP ? "TCP" : "UDP", a, (unsigned)f->key.src_port, b,
            (unsigned)f->key.dst_port, f->packets, f->bytes);
  }
}

void flow_table_free(flow_table_t *t)
{
  free(t->flows);
  flow_table_init(t);
}

void format_time(int64_t usec, char *out, size_t size)
{
  /* Work with the magnitude so that -0.5 s prints as -0.500000, and so that
   * INT64_MIN does not overflow when negated. */
  uint64_t mag = usec < 0 ? (uint64_t)(-(usec + 1)) + 1 : (uint64_t)usec;
  snprintf(out, size, "%s%" PRIu64 ".%06" PRIu64, usec < 0 ? "-" : "", mag / 1000000,
           mag % 1000000);
}

int report_run(const uint8_t *data, size_t len, bool summary_only, FILE *out, FILE *err)
{
  pcap_reader_t r;
  pcap_status_t status = pcap_open(&r, data, len);
  if (status != PCAP_OK) {
    fprintf(err, "myapp: file header: %s\n", pcap_strerror(status));
    return EXIT_BAD_FILE;
  }

  flow_table_t flows;
  flow_table_init(&flows);
  pcap_record_t rec;
  int64_t first = 0;
  while ((status = pcap_next(&r, &rec)) == PCAP_OK) {
    int64_t now = (int64_t)rec.ts_sec * 1000000 + (int64_t)rec.ts_usec;
    if (r.frames == 1) {
      first = now;
    }

    frame_info_t info;
    decode_frame(rec.data, rec.caplen, rec.origlen, &info);
    if (!summary_only) {
      char when[32];
      format_time(now - first, when, sizeof when);
      fprintf(out, "%" PRIu32 " %s %s\n", r.frames, when, info.desc);
    }
    if (info.has_flow) {
      bool added = flow_table_add(&flows, &info.key, rec.origlen);
      if (!added) { // GCOVR_EXCL_START
        fprintf(err, "myapp: frame %" PRIu32 ": out of memory\n", r.frames);
        flow_table_free(&flows);
        return EXIT_BAD_FILE;
      } // GCOVR_EXCL_STOP
    }
  }

  if (status != PCAP_END) {
    fprintf(err, "myapp: frame %" PRIu32 ": %s\n", r.frames + 1, pcap_strerror(status));
    flow_table_free(&flows);
    return EXIT_BAD_FILE;
  }

  if (!summary_only) {
    fputc('\n', out);
  }
  flow_table_print(&flows, out);
  flow_table_free(&flows);
  return EXIT_OK;
}

```

### lab.h

```c

#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * P4 - Packet capture and analysis.
 *
 * The program is built in three layers, and each one only uses the layers
 * above it in this file:
 *
 *   1. The pcap reader walks a capture that is already in memory and hands
 *      out one record at a time. It never touches a file.
 *   2. The header parsers turn bytes into structs, one protocol each, plus
 *      the Internet checksum and the formatting of addresses and flags. They
 *      do no I/O and no allocation.
 *   3. Decoding and reporting walks one frame down the stack, keeps the flow
 *      table, and writes the whole report to a FILE *.
 *
 * Every function that reads bytes takes a pointer and a length and never
 * looks past that length. Every IPv4 address is a uint32_t in host byte
 * order, so the first octet of 68.85.2.1 is the most significant byte.
 */

/* ------------------------------------------------------------------------
 * Byte order helpers
 *
 * Each builds its value a byte at a time with shifts, so the result does not
 * depend on the byte order of the machine or on the alignment of p. The
 * caller guarantees that p points at 2 or 4 readable bytes.
 * --------------------------------------------------------------------- */

/** @brief Read a 16-bit big endian (network order) value. */
uint16_t read_be16(const uint8_t *p);

/** @brief Read a 32-bit big endian (network order) value. */
uint32_t read_be32(const uint8_t *p);

/** @brief Read a 16-bit little endian value. */
uint16_t read_le16(const uint8_t *p);

/** @brief Read a 32-bit little endian value. */
uint32_t read_le32(const uint8_t *p);

/* ------------------------------------------------------------------------
 * Layer 1 - The pcap reader
 * --------------------------------------------------------------------- */

#define PCAP_MAGIC 0xa1b2c3d4u
#define PCAP_FILE_HEADER_LEN 24
#define PCAP_RECORD_HEADER_LEN 16
#define PCAP_LINKTYPE_ETHERNET 1

/** What pcap_open() and pcap_next() found. */
typedef enum {
  PCAP_OK = 0,           /**< a record was returned (or the header is good) */
  PCAP_END,              /**< no more records: the whole file was read */
  PCAP_ERR_SHORT_HEADER, /**< shorter than the 24 byte file header */
  PCAP_ERR_PCAPNG,       /**< a pcapng file, not a pcap file */
  PCAP_ERR_MAGIC,        /**< the magic number is wrong in both byte orders */
  PCAP_ERR_VERSION,      /**< the major version is not 2 */
  PCAP_ERR_LINKTYPE,     /**< the link type is not 1 (Ethernet) */
  PCAP_ERR_RECORD_HEADER,/**< a record header runs past the end of the file */
  PCAP_ERR_RECORD_DATA,  /**< a record's data runs past the end of the file */
  PCAP_ERR_CAPLEN        /**< captured length is more than the original length */
} pcap_status_t;

/** A capture in memory, being read one record at a time. */
typedef struct {
  const uint8_t *data;  /**< the whole file */
  size_t len;           /**< its length in bytes */
  size_t offset;        /**< where the next record header starts */
  bool big_endian;      /**< byte order of the pcap headers */
  uint16_t version_major;
  uint16_t version_minor;
  uint32_t snaplen;
  uint32_t linktype;
  uint32_t frames;      /**< records returned so far */
} pcap_reader_t;

/** One record. data points into the reader's buffer. */
typedef struct {
  uint32_t ts_sec;      /**< timestamp, seconds since the epoch */
  uint32_t ts_usec;     /**< timestamp, microseconds */
  uint32_t caplen;      /**< bytes of the frame that were kept */
  uint32_t origlen;     /**< bytes of the frame on the wire */
  const uint8_t *data;  /**< caplen bytes of the frame */
} pcap_record_t;

/**
 * @brief Check the file header of a capture that is already in memory.
 *
 * The buffer must stay valid for as long as the reader is used; the reader
 * keeps a pointer to it and never copies or frees it.
 *
 * @param r The reader to set up.
 * @param data The whole file. May be NULL only when len is 0.
 * @param len The length of the file in bytes.
 * @return PCAP_OK, or the reason the file header is not acceptable.
 */
pcap_status_t pcap_open(pcap_reader_t *r, const uint8_t *data, size_t len);

/**
 * @brief Hand out the next record.
 *
 * On PCAP_OK rec is filled in and r->frames is its frame number. On an error
 * the frame number of the bad record is r->frames + 1, and the reader stays
 * at that record, so calling again gives the same error.
 *
 * @return PCAP_OK, PCAP_END at a clean end of file, or the problem found.
 */
pcap_status_t pcap_next(pcap_reader_t *r, pcap_record_t *rec);

/** @brief A short English description of a status, for error messages. */
const char *pcap_strerror(pcap_status_t status);

/* ------------------------------------------------------------------------
 * Layer 2 - The header parsers
 * --------------------------------------------------------------------- */

#define ETH_HDR_LEN 14
#define ETH_ALEN 6
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806

#define ARP_LEN 28
#define ARP_OP_REQUEST 1
#define ARP_OP_REPLY 2

#define IPV4_MIN_HDR_LEN 20
#define IPV4_FLAG_DF 0x2
#define IPV4_FLAG_MF 0x1
#define IP_PROTO_ICMP 1
#define IP_PROTO_TCP 6
#define IP_PROTO_UDP 17

#define TCP_MIN_HDR_LEN 20
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_URG 0x20
#define TCP_ECE 0x40
#define TCP_CWR 0x80

#define UDP_HDR_LEN 8

/** Room for "aa:bb:cc:dd:ee:ff" and its '\0'. */
#define MAC_STR_LEN 18
/** Room for "255.255.255.255" and its '\0'. */
#define IP_STR_LEN 16
/** Room for the longest flag string, "FSRPUEW.", and its '\0'. */
#define TCP_FLAGS_STR_LEN 10

/** What a header parser found. */
typedef enum {
  PARSE_OK = 0,  /**< the header fits and is legal; the struct is filled in */
  PARSE_SHORT,   /**< the header does not fit in the bytes given */
  PARSE_INVALID  /**< the header fits but is not legal */
} parse_status_t;

typedef struct {
  uint8_t dst[ETH_ALEN];
  uint8_t src[ETH_ALEN];
  uint16_t ethertype;
} eth_hdr_t;

typedef struct {
  uint16_t htype;     /**< hardware type, 1 for Ethernet */
  uint16_t ptype;     /**< protocol type, 0x0800 for IPv4 */
  uint8_t hlen;       /**< hardware address length, 6 */
  uint8_t plen;       /**< protocol address length, 4 */
  uint16_t op;        /**< 1 request, 2 reply */
  uint8_t sha[ETH_ALEN];
  uint32_t spa;
  uint8_t tha[ETH_ALEN];
  uint32_t tpa;
} arp_pkt_t;

typedef struct {
  uint8_t version;
  uint8_t ihl;         /**< header length in 32-bit words */
  size_t hdr_len;      /**< header length in bytes, ihl * 4 */
  uint8_t tos;
  uint16_t total_len;  /**< header plus payload, in bytes */
  uint16_t id;
  uint8_t flags;       /**< the top three bits of the fragment word */
  uint16_t frag_offset;/**< in 8 byte units */
  uint8_t ttl;
  uint8_t proto;
  uint16_t checksum;
  uint32_t src;
  uint32_t dst;
  bool checksum_ok;    /**< the header checksum verifies */
} ipv4_hdr_t;

typedef struct {
  uint16_t src_port;
  uint16_t dst_port;
  uint32_t seq;
  uint32_t ack;
  uint8_t data_offset; /**< header length in 32-bit words */
  size_t hdr_len;      /**< header length in bytes, data_offset * 4 */
  uint8_t flags;
  uint16_t window;
  uint16_t checksum;
  uint16_t urgent;
} tcp_hdr_t;

typedef struct {
  uint16_t src_port;
  uint16_t dst_port;
  uint16_t length;     /**< header plus payload, in bytes */
  uint16_t checksum;
} udp_hdr_t;

/**
 * @brief Parse an Ethernet II header.
 * @return PARSE_SHORT when len < 14, PARSE_OK otherwise.
 */
parse_status_t eth_parse(const uint8_t *p, size_t len, eth_hdr_t *out);

/**
 * @brief Parse an ARP packet.
 * @return PARSE_SHORT when len < 28, PARSE_INVALID when it is not IPv4 over
 *         Ethernet (hardware type 1, protocol 0x0800, lengths 6 and 4).
 */
parse_status_t arp_parse(const uint8_t *p, size_t len, arp_pkt_t *out);

/**
 * @brief Parse an IPv4 header and verify its checksum.
 *
 * PARSE_SHORT when len < 20 or the IHL runs past len. PARSE_INVALID when the
 * version is not 4, the IHL is under 5, the total length is shorter than the
 * header, or the total length is longer than len and the frame was not cut
 * short by the snaplen. A bad header checksum is not a parse failure; it is
 * reported in out->checksum_ok.
 *
 * @param p The start of the datagram.
 * @param len The bytes of the datagram that were captured.
 * @param truncated True when the capture did not keep the whole frame.
 */
parse_status_t ipv4_parse(const uint8_t *p, size_t len, bool truncated, ipv4_hdr_t *out);

/**
 * @brief Parse a TCP header.
 * @return PARSE_SHORT when len < 20 or the header runs past len, and
 *         PARSE_INVALID when the data offset is under 5.
 */
parse_status_t tcp_parse(const uint8_t *p, size_t len, tcp_hdr_t *out);

/**
 * @brief Parse a UDP header.
 * @param p The start of the UDP header.
 * @param len The bytes that were captured from p onward.
 * @param ip_payload_len The IPv4 payload length, total length minus the header.
 * @return PARSE_SHORT when len < 8, and PARSE_INVALID when the UDP length is
 *         under 8 or longer than ip_payload_len.
 */
parse_status_t udp_parse(const uint8_t *p, size_t len, size_t ip_payload_len, udp_hdr_t *out);

/**
 * @brief Add bytes to a one's complement sum (RFC 1071).
 *
 * The bytes are taken as big endian 16-bit words; an odd last byte is padded
 * with a zero on the right. The result is not folded, so sums over several
 * pieces can be chained.
 *
 * @param sum The sum so far, 0 to start.
 */
uint64_t inet_sum(const uint8_t *p, size_t len, uint64_t sum);

/**
 * @brief Fold a sum to 16 bits, carrying as many times as it takes, and
 *        return its complement. Over data that holds its own correct checksum
 *        the result is 0.
 */
uint16_t inet_fold(uint64_t sum);

/** @brief The Internet checksum of p: inet_fold(inet_sum(p, len, 0)). */
uint16_t inet_checksum(const uint8_t *p, size_t len);

/**
 * @brief The TCP or UDP checksum over the IPv4 pseudo header and a segment.
 *
 * The pseudo header holds src, dst, a zero byte, proto and len. Over a
 * segment whose checksum field is correct the result is 0.
 */
uint16_t transport_checksum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg,
                            size_t len);

/** @brief Format a MAC address as six lowercase hex pairs and colons. */
void mac_format(const uint8_t mac[ETH_ALEN], char out[MAC_STR_LEN]);

/** @brief Format an address (host byte order) as a dotted quad. */
void ip_format(uint32_t addr, char out[IP_STR_LEN]);

/**
 * @brief Format TCP flags as the letters FSRPUEW for each flag set, then a
 *        '.' if ACK is set, or "none" when no flag is set at all.
 */
void tcp_flags_format(uint8_t flags, char out[TCP_FLAGS_STR_LEN]);

/* ------------------------------------------------------------------------
 * Layer 3 - Decoding and reporting
 * --------------------------------------------------------------------- */

/** Room for the longest description a frame can get, and its '\0'. */
#define DESC_LEN 160

/** The endpoints of one TCP or UDP packet, as it was sent. */
typedef struct {
  uint8_t proto; /**< IP_PROTO_TCP or IP_PROTO_UDP */
  uint32_t src;
  uint16_t src_port;
  uint32_t dst;
  uint16_t dst_port;
} flow_key_t;

/** What decode_frame() made of one frame. */
typedef struct {
  char desc[DESC_LEN]; /**< the description, without frame number or time */
  bool has_flow;       /**< the frame got a TCP or UDP line */
  flow_key_t key;      /**< its endpoints, when has_flow is true */
} frame_info_t;

/**
 * @brief Walk one Ethernet frame down the stack and describe it.
 * @param frame The captured bytes.
 * @param caplen The number of captured bytes.
 * @param origlen The frame's length on the wire; more than caplen when the
 *        capture was taken with a small snaplen.
 */
void decode_frame(const uint8_t *frame, size_t caplen, size_t origlen, frame_info_t *info);

/** One conversation, both directions. Side A sent the first packet seen. */
typedef struct {
  flow_key_t key;   /**< proto and side A (src) and side B (dst) */
  uint64_t packets;
  uint64_t bytes;   /**< sum of the original lengths */
} flow_t;

/** The flows, in the order they were first seen. */
typedef struct {
  flow_t *flows;
  size_t count;
  size_t capacity;
} flow_table_t;

/** @brief Set up an empty flow table. */
void flow_table_init(flow_table_t *t);

/**
 * @brief Count one packet of origlen bytes against its flow, adding the flow
 *        if this is the first packet of it.
 * @return false only if memory ran out.
 */
bool flow_table_add(flow_table_t *t, const flow_key_t *key, size_t origlen);

/** @brief Find the flow a packet belongs to, in either direction, or NULL. */
const flow_t *flow_table_find(const flow_table_t *t, const flow_key_t *key);

/** @brief Write one line per flow to out. */
void flow_table_print(const flow_table_t *t, FILE *out);

/** @brief Free the memory the table holds and leave it empty. */
void flow_table_free(flow_table_t *t);

/** @brief Write the time between two timestamps, as seconds with six decimals. */
void format_time(int64_t usec, char *out, size_t size);

/** Exit statuses of report_run() and the program. */
#define EXIT_OK 0
#define EXIT_USAGE 1
#define EXIT_BAD_FILE 2

/**
 * @brief Run a whole capture and write the report.
 *
 * Writes one line per frame (unless summary_only), then a blank line and the
 * flow summary. When the file is not a well formed pcap file, the frames up to
 * the problem are written, then a message to err that says what was wrong and
 * at which frame, and the summary is skipped.
 *
 * @param data The whole capture file, already in memory.
 * @param len Its length in bytes.
 * @param summary_only Print only the flow lines.
 * @param out Where the report goes.
 * @param err Where the error message goes.
 * @return EXIT_OK when the whole capture was read, EXIT_BAD_FILE otherwise.
 */
int report_run(const uint8_t *data, size_t len, bool summary_only, FILE *out, FILE *err);

#endif // LAB_H

```

### main.c

```c

/* getopt() and optind are POSIX, not ISO C. */
#define _POSIX_C_SOURCE 200809L

#include "lab.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *out)
{
  fprintf(out, "Usage: myapp [-s] <capture>\n"
               "\n"
               "  -s         print only the flow summary\n"
               "  <capture>  a pcap file of Ethernet frames\n");
}

/**
 * Read a whole file into memory. The caller frees *data. Returns false and
 * prints a message when the file cannot be read.
 */
static bool read_file(const char *path, uint8_t **data, size_t *len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    fprintf(stderr, "myapp: %s: %s\n", path, strerror(errno));
    return false;
  }

  uint8_t *buf = NULL;
  size_t size = 0;
  size_t capacity = 0;
  for (;;) {
    if (size == capacity) {
      size_t grown = capacity == 0 ? 65536 : capacity * 2;
      uint8_t *bigger = realloc(buf, grown);
      if (bigger == NULL) {
        fprintf(stderr, "myapp: %s: out of memory\n", path);
        free(buf);
        fclose(f);
        return false;
      }
      buf = bigger;
      capacity = grown;
    }
    size_t n = fread(buf + size, 1, capacity - size, f);
    size += n;
    if (n == 0) {
      break;
    }
  }

  if (ferror(f)) {
    fprintf(stderr, "myapp: %s: read error\n", path);
    free(buf);
    fclose(f);
    return false;
  }
  fclose(f);
  *data = buf;
  *len = size;
  return true;
}

int main(int argc, char *argv[])
{
  if (argc == 1) {
    usage(stdout);
    return EXIT_OK;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1) {
    switch (opt) {
    case 's':
      summary_only = true;
      break;
    default:
      usage(stderr);
      return EXIT_USAGE;
    }
  }
  if (optind != argc - 1) {
    usage(stderr);
    return EXIT_USAGE;
  }

  uint8_t *data = NULL;
  size_t len = 0;
  if (!read_file(argv[optind], &data, &len)) {
    return EXIT_BAD_FILE;
  }
  int status = report_run(data, len, summary_only, stdout, stderr);
  free(data);
  return status;
}

```

## Tests Files
### lab-test.c

```c

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

#define IP(a, b, c, d) \
  (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))

#define LAPTOP IP(68, 85, 2, 101)
#define ROUTER IP(68, 85, 2, 1)
#define GOOGLE IP(64, 233, 169, 105)

static const uint8_t MAC_LAPTOP[6] = {0x00, 0x16, 0xd3, 0x23, 0x68, 0x8a};
static const uint8_t MAC_ROUTER[6] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};

void setUp(void) {}

void tearDown(void) {}

/* ------------------------------------------------------------------------
 * Frame builders
 *
 * These write frames byte by byte, so a test can build a correct frame and
 * then break exactly one thing in it.
 * --------------------------------------------------------------------- */

static void put16(uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void put_eth(uint8_t *f, uint16_t type)
{
  memcpy(f, MAC_ROUTER, 6);
  memcpy(f + 6, MAC_LAPTOP, 6);
  put16(f + 12, type);
}

/** Recompute the IPv4 header checksum of the datagram at ip. */
static void fix_ip_cksum(uint8_t *ip)
{
  size_t hl = (size_t)(ip[0] & 0x0f) * 4;
  put16(ip + 10, 0);
  put16(ip + 10, inet_checksum(ip, hl));
}

/** Recompute the TCP or UDP checksum of the datagram at ip. */
static void fix_l4_cksum(uint8_t *ip)
{
  size_t hl = (size_t)(ip[0] & 0x0f) * 4;
  size_t seg_len = (size_t)read_be16(ip + 2) - hl;
  uint8_t *seg = ip + hl;
  uint8_t proto = ip[9];
  size_t at = proto == IP_PROTO_TCP ? 16 : 6;
  put16(seg + at, 0);
  uint16_t c = transport_checksum(read_be32(ip + 12), read_be32(ip + 16), proto, seg, seg_len);
  if (proto == IP_PROTO_UDP && c == 0) {
    c = 0xffff;
  }
  put16(seg + at, c);
}

/** An IPv4 header with opt_len bytes of NOP options. Returns its length. */
static size_t put_ipv4(uint8_t *ip, uint8_t proto, size_t opt_len, size_t payload_len, uint32_t src,
                       uint32_t dst)
{
  size_t hl = 20 + opt_len;
  memset(ip, 0, hl);
  ip[0] = (uint8_t)(0x40 | (hl / 4));
  put16(ip + 2, (uint16_t)(hl + payload_len));
  put16(ip + 4, 0x1234);
  put16(ip + 6, 0x4000); /* DF */
  ip[8] = 64;
  ip[9] = proto;
  put32(ip + 12, src);
  put32(ip + 16, dst);
  memset(ip + 20, 0x01, opt_len);
  fix_ip_cksum(ip);
  return hl;
}

/**
 * Build Ethernet + IPv4 + TCP + payload with good checksums. ip_opt and
 * tcp_opt are the bytes of options. The frame is padded with zeros to pad_to
 * bytes. Returns the frame length.
 */
static size_t tcp_frame(uint8_t *f, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport,
                        uint8_t flags, size_t ip_opt, size_t tcp_opt, const char *payload,
                        size_t pad_to)
{
  size_t plen = strlen(payload);
  size_t th = 20 + tcp_opt;
  put_eth(f, ETHERTYPE_IPV4);
  uint8_t *ip = f + 14;
  size_t hl = put_ipv4(ip, IP_PROTO_TCP, ip_opt, th + plen, src, dst);
  uint8_t *t = ip + hl;
  memset(t, 0, th);
  put16(t, sport);
  put16(t + 2, dport);
  put32(t + 4, 1000);
  put32(t + 8, 2000);
  t[12] = (uint8_t)((th / 4) << 4);
  t[13] = flags;
  put16(t + 14, 502);
  memset(t + 20, 0x01, tcp_opt);
  memcpy(t + th, payload, plen);
  fix_l4_cksum(ip);
  size_t n = 14 + hl + th + plen;
  if (n < pad_to) {
    memset(f + n, 0, pad_to - n);
    n = pad_to;
  }
  return n;
}

/** Build Ethernet + IPv4 + UDP + payload like tcp_frame(). */
static size_t udp_frame(uint8_t *f, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport,
                        size_t ip_opt, const char *payload, size_t pad_to)
{
  size_t plen = strlen(payload);
  put_eth(f, ETHERTYPE_IPV4);
  uint8_t *ip = f + 14;
  size_t hl = put_ipv4(ip, IP_PROTO_UDP, ip_opt, 8 + plen, src, dst);
  uint8_t *u = ip + hl;
  put16(u, sport);
  put16(u + 2, dport);
  put16(u + 4, (uint16_t)(8 + plen));
  memcpy(u + 8, payload, plen);
  fix_l4_cksum(ip);
  size_t n = 14 + hl + 8 + plen;
  if (n < pad_to) {
    memset(f + n, 0, pad_to - n);
    n = pad_to;
  }
  return n;
}

/** Build an ARP request or reply, padded to pad_to bytes. */
static size_t arp_frame(uint8_t *f, uint16_t op, size_t pad_to)
{
  put_eth(f, ETHERTYPE_ARP);
  uint8_t *a = f + 14;
  put16(a, 1);
  put16(a + 2, ETHERTYPE_IPV4);
  a[4] = 6;
  a[5] = 4;
  put16(a + 6, op);
  if (op == ARP_OP_REPLY) {
    memcpy(a + 8, MAC_ROUTER, 6);
    put32(a + 14, ROUTER);
    memcpy(a + 18, MAC_LAPTOP, 6);
    put32(a + 24, LAPTOP);
  } else {
    memcpy(a + 8, MAC_LAPTOP, 6);
    put32(a + 14, LAPTOP);
    memset(a + 18, 0, 6);
    put32(a + 24, ROUTER);
  }
  size_t n = 42;
  if (n < pad_to) {
    memset(f + n, 0, pad_to - n);
    n = pad_to;
  }
  return n;
}

/** decode_frame() on a frame captured whole, returning its description. */
static const char *decode(const uint8_t *f, size_t len, frame_info_t *info)
{
  decode_frame(f, len, len, info);
  return info->desc;
}

/* ------------------------------------------------------------------------
 * pcap file builder
 * --------------------------------------------------------------------- */

typedef struct {
  uint8_t data[16384];
  size_t len;
  bool be;
} pcap_buf_t;

static void pb_u16(pcap_buf_t *pb, uint16_t v)
{
  if (pb->be) {
    pb->data[pb->len++] = (uint8_t)(v >> 8);
    pb->data[pb->len++] = (uint8_t)v;
  } else {
    pb->data[pb->len++] = (uint8_t)v;
    pb->data[pb->len++] = (uint8_t)(v >> 8);
  }
}

static void pb_u32(pcap_buf_t *pb, uint32_t v)
{
  if (pb->be) {
    pb_u16(pb, (uint16_t)(v >> 16));
    pb_u16(pb, (uint16_t)v);
  } else {
    pb_u16(pb, (uint16_t)v);
    pb_u16(pb, (uint16_t)(v >> 16));
  }
}

static void pb_header_full(pcap_buf_t *pb, bool be, uint32_t magic, uint16_t major,
                           uint32_t linktype)
{
  memset(pb, 0, sizeof *pb);
  pb->be = be;
  pb_u32(pb, magic);
  pb_u16(pb, major);
  pb_u16(pb, 4);
  pb_u32(pb, 0);
  pb_u32(pb, 0);
  pb_u32(pb, 65535);
  pb_u32(pb, linktype);
}

static void pb_header(pcap_buf_t *pb, bool be)
{
  pb_header_full(pb, be, PCAP_MAGIC, 2, PCAP_LINKTYPE_ETHERNET);
}

static void pb_record(pcap_buf_t *pb, uint32_t sec, uint32_t usec, const uint8_t *frame,
                      uint32_t caplen, uint32_t origlen)
{
  pb_u32(pb, sec);
  pb_u32(pb, usec);
  pb_u32(pb, caplen);
  pb_u32(pb, origlen);
  memcpy(pb->data + pb->len, frame, caplen);
  pb->len += caplen;
}

/** Run report_run() into tmpfiles and return what it wrote to out. */
static int run_report(const uint8_t *data, size_t len, bool summary_only, char *out,
                      size_t out_size, char *err, size_t err_size)
{
  FILE *o = tmpfile();
  FILE *e = tmpfile();
  TEST_ASSERT_NOT_NULL(o);
  TEST_ASSERT_NOT_NULL(e);
  int status = report_run(data, len, summary_only, o, e);
  rewind(o);
  rewind(e);
  size_t n = fread(out, 1, out_size - 1, o);
  out[n] = '\0';
  n = fread(err, 1, err_size - 1, e);
  err[n] = '\0';
  fclose(o);
  fclose(e);
  return status;
}

/* ------------------------------------------------------------------------
 * Byte order helpers
 * --------------------------------------------------------------------- */

void test_read_byte_order(void)
{
  const uint8_t b[] = {0xa1, 0xb2, 0xc3, 0xd4, 0x00};
  TEST_ASSERT_EQUAL_HEX16(0xa1b2, read_be16(b));
  TEST_ASSERT_EQUAL_HEX16(0xb2a1, read_le16(b));
  TEST_ASSERT_EQUAL_HEX32(0xa1b2c3d4, read_be32(b));
  TEST_ASSERT_EQUAL_HEX32(0xd4c3b2a1, read_le32(b));
  /* An unaligned read is fine, since every value is built a byte at a time. */
  TEST_ASSERT_EQUAL_HEX32(0xb2c3d400, read_be32(b + 1));
}

/* ------------------------------------------------------------------------
 * Layer 1 - pcap reader
 * --------------------------------------------------------------------- */

void test_pcap_open_little_endian(void)
{
  pcap_buf_t pb;
  pb_header(&pb, false);
  TEST_ASSERT_EQUAL_HEX8(0xd4, pb.data[0]);
  pcap_reader_t r;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, pb.data, pb.len));
  TEST_ASSERT_FALSE(r.big_endian);
  TEST_ASSERT_EQUAL_UINT16(2, r.version_major);
  TEST_ASSERT_EQUAL_UINT16(4, r.version_minor);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
  TEST_ASSERT_EQUAL_UINT32(1, r.linktype);
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

void test_pcap_open_big_endian(void)
{
  pcap_buf_t pb;
  pb_header(&pb, true);
  TEST_ASSERT_EQUAL_HEX8(0xa1, pb.data[0]);
  pcap_reader_t r;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, pb.data, pb.len));
  TEST_ASSERT_TRUE(r.big_endian);
  TEST_ASSERT_EQUAL_UINT16(2, r.version_major);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
}

void test_pcap_records_both_byte_orders(void)
{
  uint8_t f[128];
  size_t n = arp_frame(f, ARP_OP_REQUEST, 0);
  for (int be = 0; be <= 1; be++) {
    pcap_buf_t pb;
    pb_header(&pb, be);
    pb_record(&pb, 1000, 999999, f, (uint32_t)n, (uint32_t)n);
    pb_record(&pb, 1001, 5, f, 20, 60);
    pcap_reader_t r;
    pcap_record_t rec;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, pb.data, pb.len));
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
    TEST_ASSERT_EQUAL_UINT32(1, r.frames);
    TEST_ASSERT_EQUAL_UINT32(1000, rec.ts_sec);
    TEST_ASSERT_EQUAL_UINT32(999999, rec.ts_usec);
    TEST_ASSERT_EQUAL_UINT32(n, rec.caplen);
    TEST_ASSERT_EQUAL_UINT32(n, rec.origlen);
    TEST_ASSERT_EQUAL_MEMORY(f, rec.data, n);
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
    TEST_ASSERT_EQUAL_UINT32(2, r.frames);
    TEST_ASSERT_EQUAL_UINT32(20, rec.caplen);
    TEST_ASSERT_EQUAL_UINT32(60, rec.origlen);
    TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
    TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
  }
}

void test_pcap_open_cut_inside_file_header(void)
{
  pcap_buf_t pb;
  pb_header(&pb, false);
  pcap_reader_t r;
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, pb.data, 7));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, pb.data, 23));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, pb.data, 3));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, NULL, 0));
}

void test_pcap_open_rejects_pcapng(void)
{
  uint8_t ng[32] = {0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a};
  pcap_reader_t r;
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, ng, sizeof ng));
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, ng, 4));
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));

  /* Almost pcapng, one byte off in each position: just a bad magic. */
  for (size_t i = 0; i < 4; i++) {
    uint8_t near[32];
    memcpy(near, ng, sizeof near);
    near[i] ^= 0x01;
    TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, near, sizeof near));
  }
}

void test_pcap_open_rejects_bad_headers(void)
{
  pcap_buf_t pb;
  pcap_reader_t r;
  pb_header_full(&pb, false, 0xa1b23c4d, 2, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, pb.data, pb.len));
  pb_header_full(&pb, false, 0x12345678, 2, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, pb.data, pb.len));
  pb_header_full(&pb, true, PCAP_MAGIC, 1, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, pb.data, pb.len));
  pb_header_full(&pb, false, PCAP_MAGIC, 3, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, pb.data, pb.len));
  pb_header_full(&pb, false, PCAP_MAGIC, 2, 101);
  TEST_ASSERT_EQUAL(PCAP_ERR_LINKTYPE, pcap_open(&r, pb.data, pb.len));
  pb_header_full(&pb, true, PCAP_MAGIC, 2, 0);
  TEST_ASSERT_EQUAL(PCAP_ERR_LINKTYPE, pcap_open(&r, pb.data, pb.len));
}

void test_pcap_next_cut_inside_record_header(void)
{
  uint8_t f[64];
  size_t n = arp_frame(f, ARP_OP_REQUEST, 0);
  pcap_buf_t pb;
  pb_header(&pb, false);
  pb_record(&pb, 1, 0, f, (uint32_t)n, (uint32_t)n);
  pb_record(&pb, 2, 0, f, (uint32_t)n, (uint32_t)n);
  size_t cut = 24 + 16 + n + 9; /* 9 bytes into the second record header */
  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, pb.data, cut));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECORD_HEADER, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(1, r.frames);
  /* The reader stays put on an error. */
  TEST_ASSERT_EQUAL(PCAP_ERR_RECORD_HEADER, pcap_next(&r, &rec));
}

void test_pcap_next_cut_inside_record_data(void)
{
  uint8_t f[64];
  size_t n = arp_frame(f, ARP_OP_REQUEST, 0);
  pcap_buf_t pb;
  pb_header(&pb, true);
  pb_record(&pb, 1, 0, f, (uint32_t)n, (uint32_t)n);
  pcap_reader_t r;
  pcap_record_t rec;
  /* Exactly the header, then one byte of data short. */
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, pb.data, 24 + 16));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, pb.data, pb.len - 1));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(0, r.frames);
}

void test_pcap_next_huge_caplen_does_not_wrap(void)
{
  pcap_buf_t pb;
  pb_header(&pb, false);
  pb_u32(&pb, 0);
  pb_u32(&pb, 0);
  pb_u32(&pb, 0xffffffff);
  pb_u32(&pb, 0xffffffff);
  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, pb.data, pb.len));
  TEST_ASSERT_EQUAL(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
}

void test_pcap_next_caplen_more_than_origlen(void)
{
  uint8_t f[64];
  size_t n = arp_frame(f, ARP_OP_REQUEST, 0);
  pcap_buf_t pb;
  pb_header(&pb, false);
  pb_record(&pb, 1, 0, f, (uint32_t)n, (uint32_t)n - 1);
  pcap_reader_t r;
  pcap_record_t rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, pb.data, pb.len));
  TEST_ASSERT_EQUAL(PCAP_ERR_CAPLEN, pcap_next(&r, &rec));
}

void test_pcap_strerror(void)
{
  pcap_status_t all[] = {PCAP_OK,          PCAP_END,         PCAP_ERR_SHORT_HEADER,
                         PCAP_ERR_PCAPNG,  PCAP_ERR_MAGIC,   PCAP_ERR_VERSION,
                         PCAP_ERR_LINKTYPE, PCAP_ERR_RECORD_HEADER, PCAP_ERR_RECORD_DATA,
                         PCAP_ERR_CAPLEN};
  for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
    const char *msg = pcap_strerror(all[i]);
    TEST_ASSERT_NOT_NULL(msg);
    TEST_ASSERT_TRUE(strlen(msg) > 0);
    for (size_t j = 0; j < i; j++) {
      TEST_ASSERT_NOT_EQUAL(0, strcmp(msg, pcap_strerror(all[j])));
    }
  }
  TEST_ASSERT_EQUAL_STRING("unknown error", pcap_strerror((pcap_status_t)99));
}

/* ------------------------------------------------------------------------
 * Layer 2 - header parsers
 * --------------------------------------------------------------------- */

void test_eth_parse(void)
{
  uint8_t f[64];
  arp_frame(f, ARP_OP_REQUEST, 0);
  eth_hdr_t eth;
  TEST_ASSERT_EQUAL(PARSE_SHORT, eth_parse(f, 13, &eth));
  TEST_ASSERT_EQUAL(PARSE_SHORT, eth_parse(NULL, 0, &eth));
  TEST_ASSERT_EQUAL(PARSE_OK, eth_parse(f, 14, &eth));
  TEST_ASSERT_EQUAL_MEMORY(MAC_ROUTER, eth.dst, 6);
  TEST_ASSERT_EQUAL_MEMORY(MAC_LAPTOP, eth.src, 6);
  TEST_ASSERT_EQUAL_HEX16(ETHERTYPE_ARP, eth.ethertype);
}

void test_arp_parse(void)
{
  uint8_t f[64];
  arp_frame(f, ARP_OP_REPLY, 0);
  const uint8_t *a = f + 14;
  arp_pkt_t arp;
  TEST_ASSERT_EQUAL(PARSE_SHORT, arp_parse(a, 27, &arp));
  TEST_ASSERT_EQUAL(PARSE_OK, arp_parse(a, 28, &arp));
  TEST_ASSERT_EQUAL_UINT16(ARP_OP_REPLY, arp.op);
  TEST_ASSERT_EQUAL_MEMORY(MAC_ROUTER, arp.sha, 6);
  TEST_ASSERT_EQUAL_HEX32(ROUTER, arp.spa);
  TEST_ASSERT_EQUAL_MEMORY(MAC_LAPTOP, arp.tha, 6);
  TEST_ASSERT_EQUAL_HEX32(LAPTOP, arp.tpa);
}

void test_arp_parse_rejects_non_ipv4_over_ethernet(void)
{
  /* Break each of the four fields in turn. */
  const size_t at[] = {1, 3, 4, 5};
  for (size_t i = 0; i < 4; i++) {
    uint8_t f[64];
    arp_frame(f, ARP_OP_REQUEST, 0);
    f[14 + at[i]] ^= 0x02;
    arp_pkt_t arp;
    TEST_ASSERT_EQUAL(PARSE_INVALID, arp_parse(f + 14, 28, &arp));
  }
}

void test_ipv4_parse(void)
{
  uint8_t f[128];
  size_t n = udp_frame(f, LAPTOP, 1, ROUTER, 2, 0, "abc", 0);
  uint8_t *ip = f + 14;
  ipv4_hdr_t h;
  TEST_ASSERT_EQUAL(PARSE_OK, ipv4_parse(ip, n - 14, false, &h));
  TEST_ASSERT_EQUAL_UINT8(4, h.version);
  TEST_ASSERT_EQUAL_UINT8(5, h.ihl);
  TEST_ASSERT_EQUAL_size_t(20, h.hdr_len);
  TEST_ASSERT_EQUAL_UINT16(31, h.total_len);
  TEST_ASSERT_EQUAL_HEX16(0x1234, h.id);
  TEST_ASSERT_EQUAL_HEX8(IPV4_FLAG_DF, h.flags);
  TEST_ASSERT_EQUAL_UINT16(0, h.frag_offset);
  TEST_ASSERT_EQUAL_UINT8(64, h.ttl);
  TEST_ASSERT_EQUAL_UINT8(IP_PROTO_UDP, h.proto);
  TEST_ASSERT_EQUAL_HEX32(LAPTOP, h.src);
  TEST_ASSERT_EQUAL_HEX32(ROUTER, h.dst);
  TEST_ASSERT_TRUE(h.checksum_ok);
}

void test_ipv4_parse_known_checksum(void)
{
  /* A textbook header whose checksum is 0xb861. */
  const uint8_t ip[] = {0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11,
                        0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7};
  ipv4_hdr_t h;
  TEST_ASSERT_EQUAL(PARSE_OK, ipv4_parse(ip, sizeof ip, true, &h));
  TEST_ASSERT_EQUAL_HEX16(0xb861, h.checksum);
  TEST_ASSERT_TRUE(h.checksum_ok);
  uint8_t bad[20];
  memcpy(bad, ip, sizeof bad);
  bad[11] = 0x62;
  TEST_ASSERT_EQUAL(PARSE_OK, ipv4_parse(bad, sizeof bad, true, &h));
  TEST_ASSERT_FALSE(h.checksum_ok);
}

void test_ipv4_parse_with_options(void)
{
  uint8_t f[128];
  size_t n = udp_frame(f, LAPTOP, 1, ROUTER, 2, 8, "abc", 0);
  ipv4_hdr_t h;
  TEST_ASSERT_EQUAL(PARSE_OK, ipv4_parse(f + 14, n - 14, false, &h));
  TEST_ASSERT_EQUAL_UINT8(7, h.ihl);
  TEST_ASSERT_EQUAL_size_t(28, h.hdr_len);
  TEST_ASSERT_TRUE(h.checksum_ok);
}

void test_ipv4_parse_malformed(void)
{
  uint8_t f[128];
  size_t n = udp_frame(f, LAPTOP, 1, ROUTER, 2, 4, "abcdef", 0);
  uint8_t *ip = f + 14;
  size_t len = n - 14;
  ipv4_hdr_t h;

  /* Fewer than 20 bytes. */
  TEST_ASSERT_EQUAL(PARSE_SHORT, ipv4_parse(ip, 19, false, &h));

  /* Version 6. */
  uint8_t v[128];
  memcpy(v, ip, len);
  v[0] = 0x65;
  TEST_ASSERT_EQUAL(PARSE_INVALID, ipv4_parse(v, len, false, &h));

  /* IHL under 5. */
  memcpy(v, ip, len);
  v[0] = 0x44;
  TEST_ASSERT_EQUAL(PARSE_INVALID, ipv4_parse(v, len, false, &h));

  /* An IHL that runs past the captured bytes: 24 byte header, 22 captured. */
  TEST_ASSERT_EQUAL(PARSE_SHORT, ipv4_parse(ip, 22, false, &h));

  /* A total length shorter than the header. */
  memcpy(v, ip, len);
  put16(v + 2, 23);
  TEST_ASSERT_EQUAL(PARSE_INVALID, ipv4_parse(v, len, false, &h));

  /* A total length longer than the captured bytes. */
  memcpy(v, ip, len);
  put16(v + 2, (uint16_t)(len + 1));
  TEST_ASSERT_EQUAL(PARSE_INVALID, ipv4_parse(v, len, false, &h));
  /* ...is fine when the snaplen cut the frame short. */
  TEST_ASSERT_EQUAL(PARSE_OK, ipv4_parse(v, len, true, &h));
}

void test_tcp_parse(void)
{
  uint8_t f[128];
  size_t n = tcp_frame(f, LAPTOP, 49152, GOOGLE, 80, TCP_SYN | TCP_ACK, 0, 12, "hi", 0);
  const uint8_t *t = f + 34;
  tcp_hdr_t h;
  TEST_ASSERT_EQUAL(PARSE_OK, tcp_parse(t, n - 34, &h));
  TEST_ASSERT_EQUAL_UINT16(49152, h.src_port);
  TEST_ASSERT_EQUAL_UINT16(80, h.dst_port);
  TEST_ASSERT_EQUAL_UINT32(1000, h.seq);
  TEST_ASSERT_EQUAL_UINT32(2000, h.ack);
  TEST_ASSERT_EQUAL_UINT8(8, h.data_offset);
  TEST_ASSERT_EQUAL_size_t(32, h.hdr_len);
  TEST_ASSERT_EQUAL_HEX8(TCP_SYN | TCP_ACK, h.flags);
  TEST_ASSERT_EQUAL_UINT16(502, h.window);
  TEST_ASSERT_EQUAL_UINT16(0, h.urgent);
  TEST_ASSERT_EQUAL_HEX16(read_be16(t + 16), h.checksum);
}

void test_tcp_parse_malformed(void)
{
  uint8_t f[128];
  tcp_frame(f, LAPTOP, 1, GOOGLE, 2, TCP_SYN, 0, 4, "", 0);
  uint8_t *t = f + 34;
  tcp_hdr_t h;
  /* Fewer than 20 bytes. */
  TEST_ASSERT_EQUAL(PARSE_SHORT, tcp_parse(t, 19, &h));
  /* A 24 byte header with only 20 captured. */
  TEST_ASSERT_EQUAL(PARSE_SHORT, tcp_parse(t, 20, &h));
  TEST_ASSERT_EQUAL(PARSE_OK, tcp_parse(t, 24, &h));
  /* A data offset under 5. */
  t[12] = 0x40;
  TEST_ASSERT_EQUAL(PARSE_INVALID, tcp_parse(t, 24, &h));
}

void test_udp_parse(void)
{
  uint8_t f[128];
  size_t n = udp_frame(f, LAPTOP, 51334, IP(68, 87, 71, 226), 53, 0, "query", 0);
  const uint8_t *u = f + 34;
  udp_hdr_t h;
  TEST_ASSERT_EQUAL(PARSE_OK, udp_parse(u, n - 34, 13, &h));
  TEST_ASSERT_EQUAL_UINT16(51334, h.src_port);
  TEST_ASSERT_EQUAL_UINT16(53, h.dst_port);
  TEST_ASSERT_EQUAL_UINT16(13, h.length);
  TEST_ASSERT_NOT_EQUAL(0, h.checksum);
}

void test_udp_parse_malformed(void)
{
  uint8_t f[128];
  udp_frame(f, LAPTOP, 1, ROUTER, 2, 0, "abcd", 0);
  uint8_t *u = f + 34;
  udp_hdr_t h;
  /* Fewer than 8 bytes. */
  TEST_ASSERT_EQUAL(PARSE_SHORT, udp_parse(u, 7, 12, &h));
  /* A UDP length longer than the IPv4 payload. */
  TEST_ASSERT_EQUAL(PARSE_INVALID, udp_parse(u, 12, 11, &h));
  /* A UDP length under 8. */
  put16(u + 4, 7);
  TEST_ASSERT_EQUAL(PARSE_INVALID, udp_parse(u, 12, 12, &h));
}

void test_inet_checksum_rfc1071(void)
{
  const uint8_t b[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  TEST_ASSERT_EQUAL_HEX64(0x2ddf0, inet_sum(b, sizeof b, 0));
  TEST_ASSERT_EQUAL_HEX16(0x220d, inet_checksum(b, sizeof b));
  TEST_ASSERT_EQUAL_HEX16(0xffff, inet_checksum(NULL, 0));
}

void test_inet_checksum_odd_length(void)
{
  /* The odd last byte is the high byte of a word padded with zero. */
  const uint8_t b[] = {0x12, 0x34, 0x56};
  TEST_ASSERT_EQUAL_HEX64(0x1234 + 0x5600, inet_sum(b, sizeof b, 0));
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~(0x1234 + 0x5600), inet_checksum(b, sizeof b));
  const uint8_t one[] = {0x01};
  TEST_ASSERT_EQUAL_HEX16(0xfeff, inet_checksum(one, 1));
  /* Summing in pieces gives the same answer as summing all at once. */
  TEST_ASSERT_EQUAL_HEX64(inet_sum(b, 3, 0), inet_sum(b + 2, 1, inet_sum(b, 2, 0)));
}

void test_inet_checksum_carries_more_than_once(void)
{
  /* 0xffff + 0xffff + 0x0001 = 0x1ffff. Folding once gives 0x10000, which
   * carries again to 0x0001. */
  const uint8_t b[] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
  TEST_ASSERT_EQUAL_HEX64(0x1ffff, inet_sum(b, sizeof b, 0));
  TEST_ASSERT_EQUAL_HEX16(0xfffe, inet_checksum(b, sizeof b));
  TEST_ASSERT_EQUAL_HEX16(0xfffd, inet_fold(0x2ffff));
  /* All ones is one's complement zero, and takes four folds to get there. */
  TEST_ASSERT_EQUAL_HEX16(0x0000, inet_fold(0xffffffffffffffffULL));
  TEST_ASSERT_EQUAL_HEX16(0x0000, inet_fold(0xffff));
  TEST_ASSERT_EQUAL_HEX16(0xffff, inet_fold(0));
}

void test_transport_checksum(void)
{
  uint8_t f[128];
  size_t n = tcp_frame(f, LAPTOP, 49152, GOOGLE, 80, TCP_PSH | TCP_ACK, 0, 0, "GET /", 0);
  uint8_t *seg = f + 34;
  size_t seg_len = n - 34;
  TEST_ASSERT_EQUAL_HEX16(0, transport_checksum(LAPTOP, GOOGLE, IP_PROTO_TCP, seg, seg_len));
  /* The pseudo header matters: the same bytes from another address fail. */
  TEST_ASSERT_NOT_EQUAL(0, transport_checksum(ROUTER, GOOGLE, IP_PROTO_TCP, seg, seg_len));
  TEST_ASSERT_NOT_EQUAL(0, transport_checksum(LAPTOP, GOOGLE, IP_PROTO_UDP, seg, seg_len));
  /* An odd length segment (25 bytes) checks out too. */
  TEST_ASSERT_EQUAL(1, seg_len % 2);
  seg[seg_len - 1] ^= 0x10;
  TEST_ASSERT_NOT_EQUAL(0, transport_checksum(LAPTOP, GOOGLE, IP_PROTO_TCP, seg, seg_len));
}

void test_mac_format(void)
{
  char out[MAC_STR_LEN];
  mac_format(MAC_ROUTER, out);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:6f", out);
  const uint8_t all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  mac_format(all, out);
  TEST_ASSERT_EQUAL_STRING("ff:ff:ff:ff:ff:ff", out);
}

void test_ip_format(void)
{
  char out[IP_STR_LEN];
  ip_format(LAPTOP, out);
  TEST_ASSERT_EQUAL_STRING("68.85.2.101", out);
  ip_format(0xffffffff, out);
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", out);
  ip_format(0, out);
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", out);
}

void test_tcp_flags_format(void)
{
  char out[TCP_FLAGS_STR_LEN];
  tcp_flags_format(0, out);
  TEST_ASSERT_EQUAL_STRING("none", out);
  tcp_flags_format(TCP_SYN, out);
  TEST_ASSERT_EQUAL_STRING("S", out);
  tcp_flags_format(TCP_SYN | TCP_ACK, out);
  TEST_ASSERT_EQUAL_STRING("S.", out);
  tcp_flags_format(TCP_ACK, out);
  TEST_ASSERT_EQUAL_STRING(".", out);
  tcp_flags_format(TCP_PSH | TCP_ACK, out);
  TEST_ASSERT_EQUAL_STRING("P.", out);
  tcp_flags_format(TCP_FIN | TCP_ACK, out);
  TEST_ASSERT_EQUAL_STRING("F.", out);
  tcp_flags_format(0xff, out);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", out);
  tcp_flags_format(TCP_RST | TCP_URG | TCP_ECE | TCP_CWR, out);
  TEST_ASSERT_EQUAL_STRING("RUEW", out);
}

/* ------------------------------------------------------------------------
 * Layer 3 - decoding one frame
 * --------------------------------------------------------------------- */

void test_decode_ethernet(void)
{
  uint8_t f[64] = {0};
  frame_info_t info;
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", decode(f, 13, &info));
  TEST_ASSERT_FALSE(info.has_flow);
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", decode(NULL, 0, &info));
  put_eth(f, 0x86dd);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", decode(f, 60, &info));
  put_eth(f, 0x0026);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x0026", decode(f, 14, &info));
}

void test_decode_arp(void)
{
  uint8_t f[64];
  frame_info_t info;
  /* The laptop's request is captured before it is padded: 42 bytes. */
  size_t n = arp_frame(f, ARP_OP_REQUEST, 0);
  TEST_ASSERT_EQUAL_size_t(42, n);
  TEST_ASSERT_EQUAL_STRING("ARP request who-has 68.85.2.1 tell 68.85.2.101", decode(f, n, &info));
  TEST_ASSERT_FALSE(info.has_flow);
  /* The router's reply arrives padded to 60. */
  n = arp_frame(f, ARP_OP_REPLY, 60);
  TEST_ASSERT_EQUAL_size_t(60, n);
  TEST_ASSERT_EQUAL_STRING("ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f", decode(f, n, &info));
  put16(f + 20, 3);
  TEST_ASSERT_EQUAL_STRING("ARP op=3", decode(f, n, &info));
}

void test_decode_arp_malformed(void)
{
  uint8_t f[64];
  frame_info_t info;
  arp_frame(f, ARP_OP_REQUEST, 0);
  TEST_ASSERT_EQUAL_STRING("malformed ARP", decode(f, 41, &info));
  f[14 + 4] = 8;
  TEST_ASSERT_EQUAL_STRING("malformed ARP", decode(f, 42, &info));
}

void test_decode_tcp(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = tcp_frame(f, LAPTOP, 49152, GOOGLE, 80, TCP_SYN, 0, 0, "", 0);
  put32(f + 34 + 4, 3127851020u);
  put32(f + 34 + 8, 0);
  put16(f + 34 + 14, 64240);
  fix_l4_cksum(f + 14);
  TEST_ASSERT_EQUAL_STRING("TCP 68.85.2.101:49152 > 64.233.169.105:80 [S] seq=3127851020 ack=0 "
                           "win=64240 len=0 cksum=ok",
                           decode(f, n, &info));
  TEST_ASSERT_TRUE(info.has_flow);
  TEST_ASSERT_EQUAL_UINT8(IP_PROTO_TCP, info.key.proto);
  TEST_ASSERT_EQUAL_HEX32(LAPTOP, info.key.src);
  TEST_ASSERT_EQUAL_UINT16(49152, info.key.src_port);
  TEST_ASSERT_EQUAL_HEX32(GOOGLE, info.key.dst);
  TEST_ASSERT_EQUAL_UINT16(80, info.key.dst_port);
}

void test_decode_tcp_bad_checksum(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = tcp_frame(f, GOOGLE, 80, LAPTOP, 49152, TCP_ACK, 0, 0, "<html>", 0);
  f[n - 1] ^= 0xff;
  TEST_ASSERT_EQUAL_STRING("TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=1000 ack=2000 "
                           "win=502 len=6 cksum=bad",
                           decode(f, n, &info));
  TEST_ASSERT_TRUE(info.has_flow);
}

void test_decode_tcp_with_ip_and_tcp_options(void)
{
  uint8_t f[128];
  frame_info_t info;
  /* 12 bytes of IPv4 options put the TCP header at byte 32, not 20, and 12
   * bytes of TCP options make its header 32 bytes. */
  size_t n = tcp_frame(f, LAPTOP, 1, GOOGLE, 2, TCP_PSH | TCP_ACK, 12, 12, "abc", 0);
  TEST_ASSERT_EQUAL_STRING("TCP 68.85.2.101:1 > 64.233.169.105:2 [P.] seq=1000 ack=2000 "
                           "win=502 len=3 cksum=ok",
                           decode(f, n, &info));
}

void test_decode_tcp_with_padding(void)
{
  uint8_t f[128];
  frame_info_t info;
  /* A 54 byte ACK arrives padded to 60: its payload is still 0 bytes, and
   * the padding is not part of the checksum. */
  size_t n = tcp_frame(f, GOOGLE, 80, LAPTOP, 49152, TCP_ACK, 0, 0, "", 60);
  memset(f + 54, 0xee, 6);
  TEST_ASSERT_EQUAL_size_t(60, n);
  TEST_ASSERT_EQUAL_STRING("TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=1000 ack=2000 "
                           "win=502 len=0 cksum=ok",
                           decode(f, n, &info));
}

void test_decode_tcp_cut_by_snaplen(void)
{
  uint8_t f[256];
  frame_info_t info;
  char body[101];
  memset(body, 'x', 100);
  body[100] = '\0';
  size_t n = tcp_frame(f, GOOGLE, 80, LAPTOP, 49152, TCP_ACK, 0, 0, body, 0);
  TEST_ASSERT_EQUAL_size_t(154, n);
  decode_frame(f, 96, n, &info);
  TEST_ASSERT_EQUAL_STRING("TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=1000 ack=2000 "
                           "win=502 len=100 cksum=partial",
                           info.desc);
  TEST_ASSERT_TRUE(info.has_flow);
  /* The same cut without the snaplen excuse is a malformed IPv4 datagram. */
  decode_frame(f, 96, 96, &info);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", info.desc);
  TEST_ASSERT_FALSE(info.has_flow);
}

void test_decode_tcp_malformed(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = tcp_frame(f, LAPTOP, 1, GOOGLE, 2, TCP_SYN, 0, 0, "", 0);

  /* Fewer than 20 bytes of TCP inside the IPv4 total length. */
  uint8_t g[128];
  memcpy(g, f, n);
  put16(g + 14 + 2, 20 + 19);
  fix_ip_cksum(g + 14);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", decode(g, n, &info));

  /* A data offset under 5. */
  memcpy(g, f, n);
  g[34 + 12] = 0x40;
  TEST_ASSERT_EQUAL_STRING("malformed TCP", decode(g, n, &info));

  /* A data offset that runs past the captured bytes. */
  memcpy(g, f, n);
  g[34 + 12] = 0x60;
  TEST_ASSERT_EQUAL_STRING("malformed TCP", decode(g, n, &info));
  TEST_ASSERT_FALSE(info.has_flow);
}

void test_decode_udp(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = udp_frame(f, LAPTOP, 51334, IP(68, 87, 71, 226), 53, 0, "www.google.com", 0);
  TEST_ASSERT_EQUAL_STRING("UDP 68.85.2.101:51334 > 68.87.71.226:53 len=14 cksum=ok",
                           decode(f, n, &info));
  TEST_ASSERT_TRUE(info.has_flow);
  TEST_ASSERT_EQUAL_UINT8(IP_PROTO_UDP, info.key.proto);
  TEST_ASSERT_EQUAL_UINT16(53, info.key.dst_port);

  f[n - 1] ^= 0x01;
  TEST_ASSERT_EQUAL_STRING("UDP 68.85.2.101:51334 > 68.87.71.226:53 len=14 cksum=bad",
                           decode(f, n, &info));
  put16(f + 34 + 6, 0);
  TEST_ASSERT_EQUAL_STRING("UDP 68.85.2.101:51334 > 68.87.71.226:53 len=14 cksum=none",
                           decode(f, n, &info));
}

void test_decode_udp_with_options_and_padding(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = udp_frame(f, ROUTER, 67, 0xffffffff, 68, 4, "ab", 60);
  TEST_ASSERT_EQUAL_size_t(60, n);
  TEST_ASSERT_EQUAL_STRING("UDP 68.85.2.1:67 > 255.255.255.255:68 len=2 cksum=ok",
                           decode(f, n, &info));
}

void test_decode_udp_cut_by_snaplen(void)
{
  uint8_t f[512];
  frame_info_t info;
  char body[301];
  memset(body, 'd', 300);
  body[300] = '\0';
  size_t n = udp_frame(f, 0, 68, 0xffffffff, 67, 0, body, 0);
  decode_frame(f, 96, n, &info);
  TEST_ASSERT_EQUAL_STRING("UDP 0.0.0.0:68 > 255.255.255.255:67 len=300 cksum=partial", info.desc);
  /* No checksum at all wins over a partial one. */
  put16(f + 34 + 6, 0);
  decode_frame(f, 96, n, &info);
  TEST_ASSERT_EQUAL_STRING("UDP 0.0.0.0:68 > 255.255.255.255:67 len=300 cksum=none", info.desc);
}

void test_decode_udp_malformed(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = udp_frame(f, LAPTOP, 1, ROUTER, 2, 0, "abcd", 0);
  uint8_t g[128];

  /* Fewer than 8 bytes of UDP inside the IPv4 total length. */
  memcpy(g, f, n);
  put16(g + 14 + 2, 20 + 7);
  fix_ip_cksum(g + 14);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", decode(g, n, &info));

  /* A UDP length under 8. */
  memcpy(g, f, n);
  put16(g + 34 + 4, 4);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", decode(g, n, &info));

  /* A UDP length longer than the IPv4 payload. */
  memcpy(g, f, n);
  put16(g + 34 + 4, 13);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", decode(g, n, &info));
  TEST_ASSERT_FALSE(info.has_flow);
}

void test_decode_ipv4_malformed(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = udp_frame(f, LAPTOP, 1, ROUTER, 2, 0, "abcd", 0);
  uint8_t g[128];

  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(f, 14 + 19, &info));
  memcpy(g, f, n);
  g[14] = 0x55;
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(g, n, &info));
  memcpy(g, f, n);
  g[14] = 0x43;
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(g, n, &info));
  memcpy(g, f, n);
  g[14] = 0x4f;
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(g, n, &info));
  memcpy(g, f, n);
  put16(g + 14 + 2, 19);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(g, n, &info));
  memcpy(g, f, n);
  put16(g + 14 + 2, (uint16_t)(n - 14 + 1));
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", decode(g, n, &info));
}

void test_decode_ipv4_bad_header_checksum(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = udp_frame(f, IP(10, 0, 0, 1), 1, IP(10, 0, 0, 2), 2, 0, "abcd", 0);
  f[14 + 11] ^= 0x01;
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum",
                           decode(f, n, &info));
  TEST_ASSERT_FALSE(info.has_flow);
}

void test_decode_ipv4_fragments(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = udp_frame(f, IP(10, 0, 0, 1), 1, IP(10, 0, 0, 2), 2, 0, "abcd", 0);
  /* First fragment: more fragments set, offset zero. */
  put16(f + 14 + 6, 0x2000);
  fix_ip_cksum(f + 14);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", decode(f, n, &info));
  /* Last fragment: more fragments clear, offset not zero. */
  put16(f + 14 + 6, 0x00b9);
  fix_ip_cksum(f + 14);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", decode(f, n, &info));
  TEST_ASSERT_FALSE(info.has_flow);
}

void test_decode_ipv4_other_protocol(void)
{
  uint8_t f[128];
  frame_info_t info;
  size_t n = udp_frame(f, ROUTER, 0, LAPTOP, 0, 0, "time exceeded...", 0);
  f[14 + 9] = IP_PROTO_ICMP;
  fix_ip_cksum(f + 14);
  TEST_ASSERT_EQUAL_STRING("IPv4 68.85.2.1 > 68.85.2.101 proto=1", decode(f, n, &info));
  TEST_ASSERT_FALSE(info.has_flow);
}

/* ------------------------------------------------------------------------
 * Layer 3 - flow table
 * --------------------------------------------------------------------- */

static flow_key_t key(uint8_t proto, uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport)
{
  flow_key_t k = {proto, src, sport, dst, dport};
  return k;
}

void test_flow_table_both_directions(void)
{
  flow_table_t t;
  flow_table_init(&t);
  flow_key_t out = key(IP_PROTO_TCP, LAPTOP, 49152, GOOGLE, 80);
  flow_key_t back = key(IP_PROTO_TCP, GOOGLE, 80, LAPTOP, 49152);
  TEST_ASSERT_NULL(flow_table_find(&t, &out));
  TEST_ASSERT_TRUE(flow_table_add(&t, &out, 74));
  TEST_ASSERT_TRUE(flow_table_add(&t, &back, 60));
  TEST_ASSERT_TRUE(flow_table_add(&t, &out, 54));
  TEST_ASSERT_EQUAL_size_t(1, t.count);
  const flow_t *f = flow_table_find(&t, &back);
  TEST_ASSERT_NOT_NULL(f);
  TEST_ASSERT_EQUAL_PTR(f, flow_table_find(&t, &out));
  TEST_ASSERT_EQUAL_UINT64(3, f->packets);
  TEST_ASSERT_EQUAL_UINT64(188, f->bytes);
  /* Side A is the source of the first packet. */
  TEST_ASSERT_EQUAL_HEX32(LAPTOP, f->key.src);
  TEST_ASSERT_EQUAL_UINT16(49152, f->key.src_port);
  flow_table_free(&t);
  TEST_ASSERT_NULL(t.flows);
  TEST_ASSERT_EQUAL_size_t(0, t.count);
}

void test_flow_table_keys_must_match_exactly(void)
{
  const uint32_t A = IP(1, 1, 1, 1), B = IP(2, 2, 2, 2), C = IP(3, 3, 3, 3);
  flow_table_t t;
  flow_table_init(&t);
  flow_key_t k = key(IP_PROTO_TCP, A, 1, B, 2);
  flow_table_add(&t, &k, 1);

  flow_key_t same[] = {key(IP_PROTO_TCP, A, 1, B, 2), key(IP_PROTO_TCP, B, 2, A, 1)};
  for (size_t i = 0; i < 2; i++) {
    TEST_ASSERT_NOT_NULL(flow_table_find(&t, &same[i]));
  }
  /* Each differs from the flow (in one direction or the other) in a single
   * field, so every comparison gets to fail. */
  flow_key_t other[] = {
      key(IP_PROTO_UDP, A, 1, B, 2), key(IP_PROTO_TCP, A, 9, B, 2), key(IP_PROTO_TCP, A, 1, C, 2),
      key(IP_PROTO_TCP, A, 1, B, 9), key(IP_PROTO_TCP, B, 2, A, 9), key(IP_PROTO_TCP, B, 2, C, 1),
      key(IP_PROTO_TCP, C, 2, A, 1), key(IP_PROTO_TCP, B, 9, A, 1), key(IP_PROTO_TCP, A, 2, B, 1),
  };
  for (size_t i = 0; i < sizeof other / sizeof other[0]; i++) {
    TEST_ASSERT_NULL(flow_table_find(&t, &other[i]));
  }
  flow_table_free(&t);
}

void test_flow_table_grows_and_keeps_order(void)
{
  flow_table_t t;
  flow_table_init(&t);
  for (uint16_t i = 0; i < 40; i++) {
    flow_key_t k = key(i % 2 ? IP_PROTO_UDP : IP_PROTO_TCP, LAPTOP, (uint16_t)(1000 + i), GOOGLE,
                       80);
    TEST_ASSERT_TRUE(flow_table_add(&t, &k, 100));
  }
  TEST_ASSERT_EQUAL_size_t(40, t.count);
  TEST_ASSERT_TRUE(t.capacity >= 40);
  for (uint16_t i = 0; i < 40; i++) {
    TEST_ASSERT_EQUAL_UINT16(1000 + i, t.flows[i].key.src_port);
    TEST_ASSERT_EQUAL_UINT64(1, t.flows[i].packets);
  }
  flow_table_free(&t);
}

void test_flow_table_print(void)
{
  flow_table_t t;
  flow_table_init(&t);
  flow_key_t a = key(IP_PROTO_UDP, 0, 68, 0xffffffff, 67);
  flow_key_t b = key(IP_PROTO_TCP, LAPTOP, 49152, GOOGLE, 80);
  flow_key_t b2 = key(IP_PROTO_TCP, GOOGLE, 80, LAPTOP, 49152);
  flow_table_add(&t, &a, 342);
  flow_table_add(&t, &b, 74);
  flow_table_add(&t, &b2, 74);
  flow_table_add(&t, &a, 342);

  FILE *out = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  flow_table_print(&t, out);
  rewind(out);
  char buf[512];
  size_t n = fread(buf, 1, sizeof buf - 1, out);
  buf[n] = '\0';
  fclose(out);
  TEST_ASSERT_EQUAL_STRING("UDP 0.0.0.0:68 <> 255.255.255.255:67 packets=2 bytes=684\n"
                           "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=2 bytes=148\n",
                           buf);
  flow_table_free(&t);
}

void test_format_time(void)
{
  char out[32];
  format_time(0, out, sizeof out);
  TEST_ASSERT_EQUAL_STRING("0.000000", out);
  format_time(21101, out, sizeof out);
  TEST_ASSERT_EQUAL_STRING("0.021101", out);
  format_time(1204511, out, sizeof out);
  TEST_ASSERT_EQUAL_STRING("1.204511", out);
  format_time(-500000, out, sizeof out);
  TEST_ASSERT_EQUAL_STRING("-0.500000", out);
  format_time(INT64_MIN, out, sizeof out);
  TEST_ASSERT_EQUAL_STRING("-9223372036854.775808", out);
}

/* ------------------------------------------------------------------------
 * Layer 3 - whole report
 * --------------------------------------------------------------------- */

/** A small capture: ARP, a TCP handshake in both directions, DNS, ICMP. */
static void small_capture(pcap_buf_t *pb, bool be)
{
  uint8_t f[256];
  size_t n;
  pb_header(pb, be);
  n = arp_frame(f, ARP_OP_REQUEST, 0);
  pb_record(pb, 1000, 999000, f, (uint32_t)n, (uint32_t)n);
  n = arp_frame(f, ARP_OP_REPLY, 60);
  pb_record(pb, 1001, 500, f, (uint32_t)n, (uint32_t)n);
  n = tcp_frame(f, LAPTOP, 49152, GOOGLE, 80, TCP_SYN, 0, 0, "", 0);
  pb_record(pb, 1001, 1000, f, (uint32_t)n, (uint32_t)n);
  n = tcp_frame(f, GOOGLE, 80, LAPTOP, 49152, TCP_SYN | TCP_ACK, 0, 0, "", 60);
  pb_record(pb, 1001, 2000, f, (uint32_t)n, (uint32_t)n);
  n = udp_frame(f, LAPTOP, 51334, IP(68, 87, 71, 226), 53, 0, "query", 0);
  pb_record(pb, 1001, 3000, f, (uint32_t)n, (uint32_t)n);
  n = tcp_frame(f, LAPTOP, 49152, GOOGLE, 80, TCP_ACK, 0, 0, "", 0);
  pb_record(pb, 1002, 0, f, (uint32_t)n, (uint32_t)n);
  n = udp_frame(f, ROUTER, 0, LAPTOP, 0, 0, "icmp", 0);
  f[14 + 9] = IP_PROTO_ICMP;
  fix_ip_cksum(f + 14);
  pb_record(pb, 1002, 1, f, (uint32_t)n, (uint32_t)n);
}

static const char SMALL_FRAMES[] =
    "1 0.000000 ARP request who-has 68.85.2.1 tell 68.85.2.101\n"
    "2 0.001500 ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f\n"
    "3 0.002000 TCP 68.85.2.101:49152 > 64.233.169.105:80 [S] seq=1000 ack=2000 win=502 len=0 "
    "cksum=ok\n"
    "4 0.003000 TCP 64.233.169.105:80 > 68.85.2.101:49152 [S.] seq=1000 ack=2000 win=502 len=0 "
    "cksum=ok\n"
    "5 0.004000 UDP 68.85.2.101:51334 > 68.87.71.226:53 len=5 cksum=ok\n"
    "6 1.001000 TCP 68.85.2.101:49152 > 64.233.169.105:80 [.] seq=1000 ack=2000 win=502 len=0 "
    "cksum=ok\n"
    "7 1.001001 IPv4 68.85.2.1 > 68.85.2.101 proto=1\n";

static const char SMALL_FLOWS[] =
    "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=3 bytes=168\n"
    "UDP 68.85.2.101:51334 <> 68.87.71.226:53 packets=1 bytes=47\n";

void test_report_run_whole_capture(void)
{
  static pcap_buf_t pb;
  char out[4096];
  char err[256];
  char expect[4096];
  snprintf(expect, sizeof expect, "%s\n%s", SMALL_FRAMES, SMALL_FLOWS);
  for (int be = 0; be <= 1; be++) {
    small_capture(&pb, be);
    TEST_ASSERT_EQUAL(EXIT_OK, run_report(pb.data, pb.len, false, out, sizeof out, err, sizeof err));
    TEST_ASSERT_EQUAL_STRING(expect, out);
    TEST_ASSERT_EQUAL_STRING("", err);
  }
}

void test_report_run_summary_only(void)
{
  static pcap_buf_t pb;
  char out[4096];
  char err[256];
  small_capture(&pb, false);
  TEST_ASSERT_EQUAL(EXIT_OK, run_report(pb.data, pb.len, true, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING(SMALL_FLOWS, out);
}

void test_report_run_empty_capture(void)
{
  pcap_buf_t pb;
  char out[256];
  char err[256];
  pb_header(&pb, false);
  TEST_ASSERT_EQUAL(EXIT_OK, run_report(pb.data, pb.len, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("\n", out);
  TEST_ASSERT_EQUAL(EXIT_OK, run_report(pb.data, pb.len, true, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("", out);
}

void test_report_run_truncated_capture(void)
{
  static pcap_buf_t pb;
  char out[4096];
  char err[256];
  small_capture(&pb, false);
  /* Cut the file off in the middle of frame 3. */
  size_t cut = 24 + (16 + 42) + (16 + 60) + 16 + 30;
  TEST_ASSERT_EQUAL(EXIT_BAD_FILE, run_report(pb.data, cut, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("1 0.000000 ARP request who-has 68.85.2.1 tell 68.85.2.101\n"
                           "2 0.001500 ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f\n",
                           out);
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 3"));
  TEST_ASSERT_NOT_NULL(strstr(err, "record data"));

  /* With -s nothing goes to out at all. */
  TEST_ASSERT_EQUAL(EXIT_BAD_FILE, run_report(pb.data, cut, true, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("", out);
}

void test_report_run_bad_file_header(void)
{
  char out[256];
  char err[256];
  const uint8_t ng[] = {0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0};
  TEST_ASSERT_EQUAL(EXIT_BAD_FILE, run_report(ng, sizeof ng, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("", out);
  TEST_ASSERT_NOT_NULL(strstr(err, "pcapng"));
  TEST_ASSERT_EQUAL(EXIT_BAD_FILE, run_report(ng, 3, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(err, "24 byte"));
}

void test_report_run_malformed_frames_do_not_stop_it(void)
{
  static pcap_buf_t pb;
  uint8_t f[128];
  char out[4096];
  char err[256];
  pb_header(&pb, true);
  memset(f, 0, sizeof f);
  pb_record(&pb, 5, 0, f, 10, 10);
  size_t n = udp_frame(f, LAPTOP, 1, ROUTER, 2, 0, "x", 0);
  pb_record(&pb, 5, 1, f, (uint32_t)n, (uint32_t)n);
  f[14] = 0x46; /* IHL 6 with only a 20 byte header */
  pb_record(&pb, 4, 999999, f, 14 + 20, 14 + 20);
  TEST_ASSERT_EQUAL(EXIT_OK, run_report(pb.data, pb.len, false, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("1 0.000000 malformed Ethernet\n"
                           "2 0.000001 UDP 68.85.2.101:1 > 68.85.2.1:2 len=1 cksum=ok\n"
                           "3 -0.000001 malformed IPv4\n"
                           "\n"
                           "UDP 68.85.2.101:1 <> 68.85.2.1:2 packets=1 bytes=43\n",
                           out);
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_read_byte_order);
  RUN_TEST(test_pcap_open_little_endian);
  RUN_TEST(test_pcap_open_big_endian);
  RUN_TEST(test_pcap_records_both_byte_orders);
  RUN_TEST(test_pcap_open_cut_inside_file_header);
  RUN_TEST(test_pcap_open_rejects_pcapng);
  RUN_TEST(test_pcap_open_rejects_bad_headers);
  RUN_TEST(test_pcap_next_cut_inside_record_header);
  RUN_TEST(test_pcap_next_cut_inside_record_data);
  RUN_TEST(test_pcap_next_huge_caplen_does_not_wrap);
  RUN_TEST(test_pcap_next_caplen_more_than_origlen);
  RUN_TEST(test_pcap_strerror);
  RUN_TEST(test_eth_parse);
  RUN_TEST(test_arp_parse);
  RUN_TEST(test_arp_parse_rejects_non_ipv4_over_ethernet);
  RUN_TEST(test_ipv4_parse);
  RUN_TEST(test_ipv4_parse_known_checksum);
  RUN_TEST(test_ipv4_parse_with_options);
  RUN_TEST(test_ipv4_parse_malformed);
  RUN_TEST(test_tcp_parse);
  RUN_TEST(test_tcp_parse_malformed);
  RUN_TEST(test_udp_parse);
  RUN_TEST(test_udp_parse_malformed);
  RUN_TEST(test_inet_checksum_rfc1071);
  RUN_TEST(test_inet_checksum_odd_length);
  RUN_TEST(test_inet_checksum_carries_more_than_once);
  RUN_TEST(test_transport_checksum);
  RUN_TEST(test_mac_format);
  RUN_TEST(test_ip_format);
  RUN_TEST(test_tcp_flags_format);
  RUN_TEST(test_decode_ethernet);
  RUN_TEST(test_decode_arp);
  RUN_TEST(test_decode_arp_malformed);
  RUN_TEST(test_decode_tcp);
  RUN_TEST(test_decode_tcp_bad_checksum);
  RUN_TEST(test_decode_tcp_with_ip_and_tcp_options);
  RUN_TEST(test_decode_tcp_with_padding);
  RUN_TEST(test_decode_tcp_cut_by_snaplen);
  RUN_TEST(test_decode_tcp_malformed);
  RUN_TEST(test_decode_udp);
  RUN_TEST(test_decode_udp_with_options_and_padding);
  RUN_TEST(test_decode_udp_cut_by_snaplen);
  RUN_TEST(test_decode_udp_malformed);
  RUN_TEST(test_decode_ipv4_malformed);
  RUN_TEST(test_decode_ipv4_bad_header_checksum);
  RUN_TEST(test_decode_ipv4_fragments);
  RUN_TEST(test_decode_ipv4_other_protocol);
  RUN_TEST(test_flow_table_both_directions);
  RUN_TEST(test_flow_table_keys_must_match_exactly);
  RUN_TEST(test_flow_table_grows_and_keeps_order);
  RUN_TEST(test_flow_table_print);
  RUN_TEST(test_format_time);
  RUN_TEST(test_report_run_whole_capture);
  RUN_TEST(test_report_run_summary_only);
  RUN_TEST(test_report_run_empty_capture);
  RUN_TEST(test_report_run_truncated_capture);
  RUN_TEST(test_report_run_bad_file_header);
  RUN_TEST(test_report_run_malformed_frames_do_not_stop_it);
  return UNITY_END();
}

```

## Scripts Files
Report generated on 12/07/2026 at 05:58:39


---

## End of Report

SHA-256 Hash of the report: 062132c10db8882df57917470d1fce1afd6997e15f74a1a2379ab0c768d9a5a3

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: adnanmaksic/cs525-p4
- The repository visibility is public.
- The workflow was triggered by adnanmaksic
