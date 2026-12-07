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
