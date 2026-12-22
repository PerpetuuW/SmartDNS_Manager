/* SPDX-License-Identifier: MIT */
#include "core.h"
#include <arpa/inet.h>
#include <string.h>

uint16_t dns_u16(const uint8_t *p) { return (uint16_t)((unsigned)p[0] << 8 | p[1]); }
uint32_t dns_u32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
void dns_put16(uint8_t *p, uint16_t n) { p[0] = n >> 8; p[1] = n & 255; }
void dns_put32(uint8_t *p, uint32_t n) {
    p[0] = n >> 24; p[1] = (n >> 16) & 255; p[2] = (n >> 8) & 255; p[3] = n & 255;
}
bool dns_service_marker(const char *name) {
    const char suffix[]=".snapshot.smartdns.example.com";
    size_t length=strlen(name),size=sizeof(suffix)-1;
    return length>size && !strcmp(name+length-size,suffix);
}

int dns_name(const uint8_t *packet, size_t length, size_t *offset,
             char name[DNS_MAX_NAME]) {
    size_t pos = *offset, used = 0, resume = 0;
    bool jumped = false;
    for (size_t steps = 0; steps < 256; steps++) {
        if (pos >= length) return -1;
        unsigned label = packet[pos++];
        if ((label & 192) == 192) {
            if (pos >= length) return -1;
            size_t target = (label & 63) * 256 + packet[pos++];
            if (target >= pos - 2) return -1;
            if (!jumped) resume = pos;
            jumped = true;
            pos = target;
            continue;
        }
        if (label & 192) return -1;
        if (label == 0) {
            if (name) name[used] = 0;
            *offset = jumped ? resume : pos;
            return 0;
        }
        if (pos + label > length || used + label + (used != 0) >= DNS_MAX_NAME) return -1;
        if (!name) {
            used += label + (used != 0);
            pos += label;
            continue;
        }
        if (used) name[used++] = '.';
        for (unsigned i = 0; i < label; i++) {
            unsigned c = packet[pos++];
            /* Configuration and diagnostic names are ASCII / IDNA. */
            if (c <= 32 || c >= 127 || c == '.' || c == '\\') return -1;
            name[used++] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
        }
    }
    return -1;
}

int dns_question(const uint8_t *packet, size_t length, struct dns_question *q) {
    if (length < 12 || dns_u16(packet + 4) != 1) return -1;
    size_t pos = 12;
    if (dns_name(packet, length, &pos, q->name) || pos + 4 > length) return -1;
    q->type = dns_u16(packet + pos);
    q->class_id = dns_u16(packet + pos + 2);
    q->end = pos + 4;
    return 0;
}

size_t dns_make_question(uint8_t packet[512],const char *name,uint16_t type,uint16_t id) {
    if (!*name || strlen(name)>253 || strpbrk(name,"*:/\\ \t\r\n")) return 0;
    memset(packet,0,512);
    dns_put16(packet,id); dns_put16(packet+2,256); dns_put16(packet+4,1);
    size_t used=12;
    while (*name) {
        const char *dot=strchr(name,'.');
        size_t size=dot ? (size_t)(dot-name) : strlen(name);
        if (!size || size>63 || used+size+6>512) return 0;
        packet[used++]=(uint8_t)size;
        memcpy(packet+used,name,size); used+=size;
        name+=size; if (*name) name++;
    }
    packet[used++]=0; dns_put16(packet+used,type); dns_put16(packet+used+2,1);
    return used+4;
}

static int walk_packet(const uint8_t *packet,size_t length,uint8_t *mutable,uint32_t age,uint32_t *ttl) {
    if (length < 12) return -1;
    size_t pos = 12;
    uint32_t minimum = UINT32_MAX;
    for (unsigned i = 0; i < dns_u16(packet + 4); i++) {
        if (dns_name(packet, length, &pos, NULL) || pos + 4 > length) return -1;
        pos += 4;
    }
    unsigned answers = dns_u16(packet + 6) + dns_u16(packet + 8);
    unsigned total = answers + dns_u16(packet + 10);
    for (unsigned i = 0; i < total; i++) {
        if (dns_name(packet, length, &pos, NULL) || pos + 10 > length) return -1;
        uint16_t type = dns_u16(packet + pos), size = dns_u16(packet + pos + 8);
        if (pos + 10 + size > length) return -1;
        if (type != 41) {
            uint32_t value = dns_u32(packet + pos + 4);
            if (i < answers && type == 6) {
                size_t soa = pos + 10;
                if (dns_name(packet, length, &soa, NULL) ||
                    dns_name(packet, length, &soa, NULL) || soa + 20 != pos + 10 + size) return -1;
                uint32_t negative = dns_u32(packet + soa + 16);
                /* An authority SOA bounds a negative answer. Age that TTL
                 * on the wire as well, so downstream caches cannot restart it. */
                if (i >= dns_u16(packet+6) && negative < value) value = negative;
            }
            if (i < answers && value < minimum) minimum = value;
            if (mutable) dns_put32(mutable + pos + 4, value > age ? value - age : 0);
        }
        pos += 10 + size;
    }
    if (pos != length) return -1;
    *ttl = minimum == UINT32_MAX ? 0 : minimum;
    return 0;
}
int dns_age(uint8_t *packet,size_t length,uint32_t age,uint32_t *ttl) {
    return walk_packet(packet,length,packet,age,ttl);
}
int dns_validate(const uint8_t *packet,size_t length) {
    uint32_t ttl;
    return walk_packet(packet,length,NULL,0,&ttl);
}
size_t dns_udp_limit(const uint8_t *packet,size_t length) {
    struct dns_question q;
    if (dns_question(packet,length,&q)) return 512;
    size_t pos=q.end;
    unsigned preceding=dns_u16(packet+6)+dns_u16(packet+8);
    unsigned count=preceding+dns_u16(packet+10);
    for (unsigned i=0;i<count;i++) {
        if (dns_name(packet,length,&pos,NULL) || pos+10>length) return 512;
        unsigned type=dns_u16(packet+pos),size=dns_u16(packet+pos+8);
        if (pos+10+size>length) return 512;
        if (i>=preceding && type==41) {
            size_t limit=dns_u16(packet+pos+2);
            return limit<512 ? 512 : limit>1232 ? 1232 : limit;
        }
        pos+=10+size;
    }
    return 512;
}

static enum dns_failure_kind classify_servfail(const uint8_t *packet, size_t length, unsigned *ede) {
    unsigned validation = 0;
    struct dns_question question;
    if (dns_question(packet, length, &question)) return DNS_FAILURE_STOP;
    size_t pos = question.end;
    unsigned preceding = dns_u16(packet+6) + dns_u16(packet+8);
    unsigned count = preceding + dns_u16(packet+10);
    bool opt_seen = false, temporary = false;
    for (unsigned i = 0; i < count; i++) {
        size_t owner = pos;
        if (dns_name(packet, length, &pos, NULL) || pos + 10 > length) return DNS_FAILURE_STOP;
        uint16_t type = dns_u16(packet+pos), size = dns_u16(packet+pos+8);
        size_t end = pos+10+size;
        if (end > length) return DNS_FAILURE_STOP;
        if (type == 41) {
            if (i < preceding || opt_seen || packet[owner] || dns_u16(packet+pos+4))
                return DNS_FAILURE_STOP;
            opt_seen = true;
            for (size_t option = pos+10; option < end;) {
                if (end-option < 4) return DNS_FAILURE_STOP;
                uint16_t code = dns_u16(packet+option), option_length = dns_u16(packet+option+2);
                option += 4;
                if (option_length > end-option) return DNS_FAILURE_STOP;
                if (code == 15) {
                    if (option_length < 2) return DNS_FAILURE_STOP;
                    unsigned info = dns_u16(packet+option);
                    /* Not Ready, No Reachable Authority, Network Error. */
                    if (info == 14 || info == 22 || info == 23) temporary = true;
                    else if (ede && ((info >= 6 && info <= 12) || info == 25)) {
                        if (!validation) validation = info;
                    } else return DNS_FAILURE_STOP;
                }
                option += option_length;
            }
        }
        pos = end;
    }
    if (pos != length) return DNS_FAILURE_STOP;
    if (validation) {
        if (!temporary) *ede = validation;
        return DNS_FAILURE_STOP;
    }
    return temporary ? DNS_FAILURE_TEMPORARY : DNS_FAILURE_OPAQUE;
}

enum dns_failure_kind dns_classify_servfail(const uint8_t *packet, size_t length) {
    return classify_servfail(packet, length, NULL);
}

/* Only attribute a complete SERVFAIL with exclusively validation EDEs.
 * A protected or opaque failure alone says nothing about its cause. */
unsigned dns_validation_ede(const uint8_t *packet, size_t length) {
    if (length < 12 || (dns_u16(packet+2) & 0xfa3f) != 0x8002 || dns_u16(packet+6)) return 0;
    unsigned ede = 0;
    classify_servfail(packet, length, &ede);
    return ede;
}

bool dns_public_address(const char *s) {
  static const struct {
    const char *ip;
    unsigned bits;
  } denied[] = {{"0.0.0.0", 8},     {"10.0.0.0", 8},      {"100.64.0.0", 10},
                {"127.0.0.0", 8},   {"169.254.0.0", 16},  {"172.16.0.0", 12},
                {"192.0.0.0", 24},  {"192.0.2.0", 24},    {"192.168.0.0", 16},
                {"198.18.0.0", 15}, {"198.51.100.0", 24}, {"203.0.113.0", 24},
                {"224.0.0.0", 4},   {"240.0.0.0", 4},     {"::", 96},
                {"64:ff9b::", 96},  {"64:ff9b:1::", 48},  {"100::", 64},
                {"2001::", 23},     {"2001:db8::", 32},   {"2002::", 16},
                {"3fff::", 20},     {"fc00::", 7},        {"fe80::", 10},
                {"ff00::", 8}};
  uint8_t address[16], net[16];
  int family = inet_pton(AF_INET, s, address) == 1 ? AF_INET : AF_INET6;
  if (family == AF_INET6 && inet_pton(family, s, address) != 1)
    return false;
  if (family == AF_INET6 &&
      !memcmp(address, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12)) {
    char v4[16];
    inet_ntop(AF_INET, address + 12, v4, sizeof(v4));
    return dns_public_address(v4);
  }
  for (size_t i = 0; i < sizeof(denied) / sizeof(*denied); i++)
    if (inet_pton(family, denied[i].ip, net) == 1) {
      unsigned bytes = denied[i].bits / 8, bits = denied[i].bits % 8;
      if (!memcmp(address, net, bytes) &&
          (!bits || ((address[bytes] ^ net[bytes]) >> (8 - bits)) == 0))
        return false;
    }
  return true;
}
