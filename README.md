# P4: Packet Capture and Analysis

- Name: Adnan Maksic
- Email: [adnan.maksic06@gmail.com](mailto:adnan.maksic06@gmail.com)
- Class: CS525

## Overview

`myapp` reads a pcap file and walks every frame down the stack (Ethernet, then ARP or IPv4, then TCP or UDP). It prints one line per frame and then a summary of the TCP and UDP flows. It checks every IPv4 header checksum, and every TCP and UDP checksum over the pseudo header.

```bash
make all
./build/release/myapp day-in-the-life.pcap
./build/release/myapp -s day-in-the-life.pcap
./build/release/myapp malformed.pcap | diff - malformed.txt
```

Exit codes:

- 0 when the whole capture was read. Running with no arguments prints the usage and also exits 0.
- 1 for a bad command line.
- 2 when the file can't be read or isn't a well formed pcap file: too short, wrong magic, a pcapng file, wrong version or link type, a record cut off, or a captured length larger than the original. In that case every frame up to the problem is printed, a message on stderr names the problem and the frame, and the summary is skipped.

## Design

Every function that reads bytes takes a pointer and a length and never reads past that length. `src/lab.h` is split into three layers, and each layer only calls the layers above it.

1. **The pcap reader** (`pcap_open`, `pcap_next`, `pcap_strerror`). It works on a buffer that is already in memory and never opens a file, so a test can hand it any bytes, such as a file header cut off after 7 bytes.
   - `pcap_open` reads the magic number both ways to decide the byte order. Every later header field is built a byte at a time with shifts (`read_le32`, `read_be32`, ...), so there are no struct casts, no `ntohs`, and no unaligned reads.
   - `pcap_next` compares each record's caplen against the bytes *left* in the file instead of adding it to the offset, so a caplen of `0xffffffff` can't wrap around.
   - On an error the reader stays on the bad record, so the caller knows which frame it was.
2. **The header parsers** (`eth_parse`, `arp_parse`, `ipv4_parse`, `tcp_parse`, `udp_parse`). Each takes a pointer and a length and fills in a struct. It returns `PARSE_SHORT` when the header doesn't fit and `PARSE_INVALID` when it isn't legal, and it checks in the order the assignment gives.
   - This layer also holds the Internet checksum. `inet_sum` adds up 16-bit words in a 64-bit accumulator, padding an odd last byte. `inet_fold` folds until nothing carries, then complements. `transport_checksum` adds the 12 byte pseudo header in front of the segment.
   - It also holds `mac_format`, `ip_format` and `tcp_flags_format`.
   - No I/O and no allocation happen in this layer.
3. **Decoding and reporting** (`decode_frame`, the `flow_table_*` functions, `format_time`, `report_run`).
   - `decode_frame` turns one frame into its description and, for TCP and UDP, the flow key. IPv4 decides how many transport bytes are real: the smaller of the total length and the captured bytes, starting IHL × 4 bytes in. Ethernet padding past the total length is never counted, and a frame cut short by the snaplen gets `cksum=partial` instead of a wrong `bad`.
   - The flow table is a growing array searched in both directions, so side A stays the sender of the first packet and flows print in the order they were first seen.
   - `report_run` drives the whole capture and writes to any `FILE *`. The tests point it at a `tmpfile()`.

`main.c` only parses the command line with `getopt`, reads the file into memory, and calls `report_run`.

## Testing

`tests/lab-test.c` has 58 Unity tests that build every frame and pcap file byte by byte, so each test can break exactly one field. They cover:

- pcap files in both byte orders, and files cut off inside the file header, inside a record header, and inside a record's data
- a pcapng file, a bad magic, version and link type, a caplen larger than the original length, and a huge caplen
- every malformed case in Task 1, one byte array each
- IPv4 and TCP options (the transport header at byte 32, not 20)
- Ethernet padding, and frames cut short by the snaplen
- checksums over odd lengths, and sums that carry more than once (`0xffff + 0xffff + 0x0001`, and `UINT64_MAX`, which takes four folds)
- a flow seen in both directions, and every way a flow key can fail to match
- whole reports written to a `tmpfile()`

`src/lab.c` has 100% line and 100% branch coverage. The only exclusions are the `realloc` failure in the flow table and the error path it returns through.

I also ran the ASan debug build on 3000 randomly corrupted and truncated copies of the captures. None crashed, none leaked, and none read out of bounds. `malformed.pcap` matches `malformed.txt` exactly, `day-in-the-life-be.pcap` prints the same report as `day-in-the-life.pcap`, and `truncated.pcap` prints frames 1 to 12, then `myapp: frame 13: record data runs past the end of the file` on stderr, and exits 2.

## Wireshark

I did the cross-check with TShark 4.6.0, Wireshark's command-line version, which uses the same dissectors as the GUI:

- Statistics → Conversations: `tshark -q -z conv,tcp -z conv,udp`
- Validate the checksum if possible, for TCP and UDP: `-o tcp.check_checksum:TRUE -o udp.check_checksum:TRUE`
- Relative sequence numbers turned off: `-o tcp.relative_sequence_numbers:FALSE`

### Flows in `day-in-the-life.pcap`

| Flow | myapp packets | Wireshark packets | myapp bytes | Wireshark bytes |
| --- | ---: | ---: | ---: | ---: |
| UDP 0.0.0.0:68 <> 255.255.255.255:67 | 2 | 2 | 684 | 684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68 | 2 | 2 | 684 | 684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53 | 2 | 2 | 164 | 164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80 | 13 | 13 | 4403 | 4403 |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1 | 1 | 82 | 82 |

Every flow agrees, and Wireshark lists them in the same order.

I also compared every TCP and UDP field TShark reports with my output for all 20 TCP and UDP frames, in both `day-in-the-life.pcap` and `snaplen.pcap`: addresses, ports, raw seq and ack, raw window, payload length and checksum status. Every line was identical.

With checksum validation on, Wireshark flags only frame 15: `Bad checksum [should be 0xf56c]`. The field holds `0xf96c`. That's the same frame my program marks `cksum=bad`.

In `snaplen.pcap`, Wireshark shows frame 15 as `Frame Length: 1514 bytes`, `Capture Length: 96 bytes`, and ends the dissection with `[Packet size limited during capture: HTTP truncated]`. It still reports `TCP Segment Len: 1460` from the headers and leaves the checksum `[unverified]`. That is the same decision as my `len=1460 cksum=partial`.

### Disagreements

The counts matched the first time, so I had no parser bug to fix. Four differences looked like disagreements until I worked out what caused them:

- **Sequence numbers.** Wireshark shows frame 11's sequence number as 0 and frame 13's ack as 1 by default. These are relative to the first sequence number. With relative numbers off, they are 2215467233 and 2215467234, the same as mine.
- **Window.** Wireshark shows the server's `Calculated window size: 268800`. That is the raw field, 1050, times the window scale the SYN-ACK negotiated (×256). I print the raw field, as the assignment asks.
- **Frame 24.** A naive field-by-field comparison gave Wireshark an extra UDP line for frame 24. That is the probe's UDP header quoted inside the ICMP error, not a UDP datagram. Wireshark does not count it in Conversations either, and neither do I: my program prints frame 24 as `IPv4 ... proto=1` and only counts frames that get a TCP or UDP line.
- **Unverified checksums.** On `snaplen.pcap` Wireshark says "unverified" for every segment it can't check, and I say `partial`. The frames are the same: 1–4, 13, 15, 16 and 18.

### Questions

**Why do the first DHCP messages come from 0.0.0.0 and go to 255.255.255.255?**

Frames 1 to 4 are DHCP Discover, Offer, Request and ACK. In frames 1 and 3 the laptop is asking for an address, so it doesn't have one yet and has to use 0.0.0.0 as its source. It also doesn't know the DHCP server's address, or whether there is a server at all, so it sends to the limited broadcast address, 255.255.255.255. That goes out as Ethernet `ff:ff:ff:ff:ff:ff`, every host on the LAN receives it, and no router forwards it. The server's Offer and ACK (frames 2 and 4) are broadcast to port 68 too, with the broadcast flag set, because the laptop can't receive unicast at 68.85.2.101 until it has accepted that address.

**The ARP request is 42 bytes and the reply is 60. Why?**

Both carry the same 14 byte Ethernet header and 28 byte ARP packet. The capture was taken on the laptop:

- The request (frame 6) is outgoing. It was copied before the network card padded it to the 60 byte Ethernet minimum (64 with the FCS), so the capture shows 42 bytes.
- The reply (frame 7) arrived over the wire, so it was already padded with 18 bytes to 60. The FCS was stripped.

My parser reads 28 bytes of ARP and ignores the padding.

**Which frame has a bad checksum, and what did TCP do about it?**

Frame 15 is the first 1460 byte segment of the HTTP response (seq 2215467234), and it arrived corrupted. TCP has no negative ACK, so the laptop discarded it silently. Then:

1. Frame 16 arrived next (seq 2215468694, 656 bytes), leaving a hole in front of it.
2. The laptop answered with frame 17, a duplicate ACK still asking for 2215467234. It carries a SACK block for the 656 bytes it was holding, which is why frame 17 is 66 bytes instead of 54.
3. One duplicate ACK is not the three that trigger fast retransmit, so the server waited for its retransmission timer.
4. The server resent the segment as frame 18 (same seq, 1460 bytes, `cksum=ok`), about 230 ms after frame 15.
5. Frame 19 acknowledges 2215469350, which covers both the retransmission and the buffered frame 16 in one cumulative ACK.

**What is frame 24, and what made the router send it?**

Frame 24 is ICMP (`proto=1`) type 11, code 0: Time Exceeded, TTL exceeded in transit. It came from the gateway 68.85.2.1. Frame 23 is a traceroute probe: a UDP datagram to 64.233.169.105:33434, sent with a TTL of 1. Its IPv4 header also has 8 bytes of options, so the UDP header starts at byte 28, not 20. The first router decremented the TTL to 0, discarded the datagram, and sent Time Exceeded back, quoting the probe's IP header and first 8 bytes. That is how traceroute learns the address of each hop.

## Known Bugs or Issues

None known. `make leak` and `make leak-test` are clean.

## Experience

The parsing itself was the easy part. Most of the work went into deciding how many bytes are real: the frame length, the IPv4 total length and the captured length all disagree on padded frames and truncated frames, and every count has to come from the right one. Building each test frame byte by byte and then breaking one field made each case in the rubric one short test, and the ASan fuzz run confirmed that no header length is trusted before it is checked.
