/* SPDX-License-Identifier: MIT */
#include "transport.h"
#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>

/* An opaque SERVFAIL is usable with the positive control. A reported
 * policy block, unsupported algorithm or network failure is not proof. */
static bool bogus_rejected(const uint8_t *reply,size_t n) {
    struct dns_question q;
    if (dns_question(reply,n,&q) || (reply[3]&0x2f)!=2 || dns_u16(reply+6)) return false;
    size_t pos=q.end;
    unsigned authority=dns_u16(reply+8),count=authority+dns_u16(reply+10);
    for (unsigned i=0;i<count;i++) {
        if (dns_name(reply,n,&pos,NULL) || pos+10>n) return false;
        unsigned type=dns_u16(reply+pos),size=dns_u16(reply+pos+8);
        size_t end=pos+10+size;
        if (end>n) return false;
        if (type==41) {
            if (i<authority || dns_u16(reply+pos+4)) return false;
            for (size_t option=pos+10;option<end;) {
                if (end-option<4) return false;
                unsigned code=dns_u16(reply+option),length=dns_u16(reply+option+2);
                option+=4;
                if (length>end-option) return false;
                if (code==15 && (length<2 || dns_u16(reply+option)<6 || dns_u16(reply+option)>12)) return false;
                option+=length;
            }
        }
        pos=end;
    }
    return pos==n;
}

/* Paired positive and deliberately bogus queries distinguish a validator
 * from a resolver that simply happens to answer SERVFAIL. The nonce keeps
 * a previous cached result from standing in for a new check. */
enum dnssec_status dnssec_probe(struct upstream *s,const struct bootstrap_servers *boot,
                               const char *ca,uint64_t deadline) {
    static const unsigned algorithms[]={13,14,15};
    struct upstream_health health=s->health;
    uint8_t *reply=malloc(DNS_MAX_PACKET);
    if (!reply) return DNSSEC_UNKNOWN;
    enum dnssec_status status=DNSSEC_VALIDATING;
    uint32_t nonce=(uint32_t)dns_now_ms();
    for (size_t i=0;i<sizeof(algorithms)/sizeof(*algorithms);i++) {
        bool positive=false;
        for (unsigned bad=0;bad<2;bad++) {
            if (dns_now_ms()>=deadline) { status=DNSSEC_UNKNOWN; goto done; }
            char name[96];
            uint8_t query[512];
            snprintf(name,sizeof(name),"%08x%s.test-alg%u.dnscheck.tools",
                     nonce,bad ? "-badsig" : "",algorithms[i]);
            size_t n=dns_make_question(query,name,1,0),length=0;
            query[3]=0x20;
            int rc=upstream_exchange(s,boot,ca,query,n,reply,&length,deadline);
            if ((rc && rc!=UPSTREAM_DNS_ERROR) || length<12 ||
                (dns_u16(reply+2)&0x0210)) { status=DNSSEC_UNKNOWN; goto done; }
            unsigned code=reply[3]&15;
            if (!bad) {
                positive=!rc && !code && dns_u16(reply+6) && (reply[3]&0x20);
            } else if (!rc && !code && dns_u16(reply+6)) {
                status=DNSSEC_REJECTED;
                goto done;
            } else if (!positive || !bogus_rejected(reply,length)) {
                status=DNSSEC_UNKNOWN;
                goto done;
            }
        }
    }
done:
    s->health=health;
    s->health.connected=s->tls || s->quic;
    free(reply);
    return status;
}

/* RFC 6840 section 4.4. A host inside a secure zone can also lack DS.
 * Require an exact delegation, never a covering NSEC3 Opt-Out interval. */
static bool unsigned_bitmap(const uint8_t *p,size_t n) {
    if (n<3 || p[0] || !p[1] || p[1]>32 || p[1]+2U>n) return false;
    if (!(p[2]&0x20) || (p[2]&0x02) || (p[1]>=6 && (p[7]&0x10))) return false;
    int previous=-1;
    while (n) {
        if (n<3 || p[0]<=previous || !p[1] || p[1]>32 || p[1]+2U>n || !p[1+p[1]]) return false;
        previous=p[0];
        size_t step=2+p[1];
        p+=step;
        n-=step;
    }
    return true;
}

/* Hash the canonical wire name as specified by NSEC3 (RFC 5155). */
static bool nsec3_match(const char *owner,const char *zone,const uint8_t *query,size_t namesize,
                        const uint8_t *data,size_t n) {
    const char *dot=strchr(owner,'.');
    if (!dot || dot-owner!=32 || n<26 || data[0]!=1 || data[1]>1) return false;
    size_t zlen=strlen(zone),suffix=strlen(dot);
    if (zlen<=suffix || strcmp(zone+zlen-suffix,dot)) return false;
    unsigned iterations=dns_u16(data+2),salt=data[4];
    if (iterations>50 || n<26U+salt || data[5+salt]!=20 ||
        !unsigned_bitmap(data+26+salt,n-26-salt)) return false;
    uint8_t buf[512],hash[SHA_DIGEST_LENGTH];
    memcpy(buf,query+12,namesize);
    for (unsigned i=0;i<=iterations;i++) {
        memcpy(buf+namesize,data+5,salt);
        if (!SHA1(buf,namesize+salt,hash)) return false;
        memcpy(buf,hash,sizeof(hash));
        namesize=sizeof(hash);
    }
    static const char alphabet[]="0123456789abcdefghijklmnopqrstuv";
    unsigned bits=0,value=0,index=0;
    for (size_t i=0;i<sizeof(hash);i++) {
        value=(value<<8)|hash[i];
        bits+=8;
        while (bits>=5) {
            bits-=5;
            if (owner[index++]!=alphabet[(value>>bits)&31]) return false;
        }
    }
    return true;
}

/* upstream_exchange already matched and validated the complete packet.
 * Trust AD from the configured resolver, not unsigned denial records. */
static uint32_t delegation_ttl(uint8_t *r,size_t n,const char *zone,
                               const uint8_t *query,size_t namesize) {
    struct dns_question q;
    uint32_t ttl;
    if (dns_question(r,n,&q) || dns_age(r,n,0,&ttl) || !ttl) return 0;
    size_t pos=q.end;
    for (unsigned i=0;i<dns_u16(r+8);i++) {
        char owner[DNS_MAX_NAME];
        if (dns_name(r,n,&pos,owner) || pos+10>n) return 0;
        unsigned type=dns_u16(r+pos),cls=dns_u16(r+pos+2),size=dns_u16(r+pos+8);
        pos+=10;
        size_t next=pos+size;
        if (next>n || cls!=1) return 0;
        if (type==47 && !strcmp(owner,zone) && !dns_name(r,n,&pos,NULL) &&
            pos<next && unsigned_bitmap(r+pos,next-pos)) return ttl;
        if (type==50 && nsec3_match(owner,zone,query,namesize,r+pos,size)) return ttl;
        pos=next;
    }
    return 0;
}

static uint32_t prove_zone(struct upstream *s,const struct bootstrap_servers *boot,const char *ca,
                           const char *zone,uint8_t *r,unsigned *probes,uint64_t deadline) {
    while (zone && *probes<6 && dns_now_ms()<deadline) {
        uint8_t query[512];
        size_t size=dns_make_question(query,zone,43,0),n=0;
        if (!size) break;
        query[3]=0x20; /* AD, CD clear */
        query[11]=1;
        const uint8_t opt[]={0,0,41,4,208,0,0,128,0,0,0}; /* DO */
        memcpy(query+size,opt,sizeof(opt));
        (*probes)++;
        if (upstream_exchange(s,boot,ca,query,size+sizeof(opt),r,&n,deadline) ||
            (dns_u16(r+2)&0x0210) || dns_u16(r+6)) break;
        unsigned code=r[3]&15;
        if (code && (code!=3 || (r[3]&0x20))) break;
        if (r[3]&0x20) return delegation_ttl(r,n,zone,query,size-16);
        /* Below an insecure cut, DS NODATA itself is unauthenticated. */
        const char *dot=strchr(zone,'.');
        zone=dot ? dot+1 : NULL;
    }
    return 0;
}

bool dns_unsigned_reply(struct upstream *s,const struct bootstrap_servers *boot,
                        const char *ca,uint8_t *answer,size_t length,
                        unsigned *probes,uint64_t deadline) {
    struct dns_question q;
    if (*probes>=6 || dns_question(answer,length,&q) || q.class_id!=1 ||
        q.type==43 || q.type==46 || q.type==48 || q.type==255) return false;
    /* A proof for one owner cannot authorize a CNAME target in another zone. */
    size_t pos=q.end;
    for (unsigned i=0;i<dns_u16(answer+6);i++) {
        char owner[DNS_MAX_NAME];
        if (dns_name(answer,length,&pos,owner) || pos+10>length || strcmp(owner,q.name) ||
            dns_u16(answer+pos)!=q.type || dns_u16(answer+pos+2)!=1) return false;
        pos+=10+dns_u16(answer+pos+8);
    }
    uint8_t *r=malloc(DNS_MAX_PACKET);
    if (!r) return false;
    struct upstream_health health=s->health;
    uint64_t limit=dns_now_ms()+750;
    uint32_t ttl=prove_zone(s,boot,ca,q.name,r,probes,deadline<limit ? deadline : limit);
    s->health=health;
    s->health.connected=s->tls || s->quic;
    free(r);
    if (!ttl) return false;
    /* Bound both the regular answer cache and downstream caches by the proof. */
    pos=q.end;
    unsigned total=dns_u16(answer+6)+dns_u16(answer+8)+dns_u16(answer+10);
    for (unsigned i=0;i<total;i++) {
        if (dns_name(answer,length,&pos,NULL) || pos+10>length) return false;
        if (dns_u16(answer+pos)!=41 && dns_u32(answer+pos+4)>ttl) dns_put32(answer+pos+4,ttl);
        pos+=10+dns_u16(answer+pos+8);
    }
    return true;
}
