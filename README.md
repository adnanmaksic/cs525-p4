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
