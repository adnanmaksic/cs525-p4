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
