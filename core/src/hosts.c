/* SPDX-License-Identifier: MIT */
#include "core.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern const unsigned char smartdns_builtin_hosts[];
extern const size_t smartdns_builtin_hosts_size;

static int row_compare(const void *a, const void *b) {
    const struct host_row *x = a, *y = b;
    int name = strcmp(x->name, y->name);
    if (name) return name;
    if (x->family != y->family) return (int)x->family - y->family;
    return memcmp(x->address, y->address, 16);
}
static int meta_compare(const void *a, const void *b) {
    const struct host_meta *x = a, *y = b;
    int name = strcmp(x->name, y->name);
    return name ? name : (int)x->kind - y->kind;
}
/* Keep text fragments in a separate tail of the same allocation. Longest
 * literal wins, then anchored prefix, then lexical order for equal lengths. */
static bool fragment(const char *s) {
    size_t n = strlen(s);
    return n && s[n-1] == '*';
}
static int load_compare(const void *a, const void *b) {
    const struct host_meta *x = a, *y = b;
    bool fx = fragment(x->name), fy = fragment(y->name);
    if (fx != fy) return fx ? 1 : -1;
    if (fx) {
        size_t nx = strlen(x->name) - (*x->name == '*');
        size_t ny = strlen(y->name) - (*y->name == '*');
        if (nx != ny) return nx > ny ? -1 : 1;
        if ((*x->name == '*') != (*y->name == '*')) return *x->name == '*' ? 1 : -1;
    }
    return meta_compare(a,b);
}
bool hosts_pattern_matches(const char *pattern, const char *name) {
    if (!strcmp(pattern,name)) return true;
    size_t n = strlen(pattern), len = strlen(name);
    if (n > 1 && pattern[n-1] == '*') {
        bool anywhere = *pattern == '*';
        size_t literal = n - 1 - anywhere;
        if (!literal || literal > len) return false;
        if (!anywhere) return !strncmp(name,pattern,literal);
        for (size_t i=0; i<=len-literal; i++)
            if (!strncmp(name+i,pattern+1,literal)) return true;
        return false;
    }
    if (*pattern != '*') return false;
    bool subdomains = pattern[1] == '.';
    const char *suffix = pattern + 1 + subdomains;
    size_t size = strlen(suffix);
    return (len == size ? !subdomains : len > size && name[len-size-1] == '.') &&
           !strcmp(name+len-size,suffix);
}
static bool valid_name(char *s) {
    size_t n = strlen(s), label = 0;
    if (n && s[n - 1] == '.') s[--n] = 0;
    if (!n || n > 253) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') s[i] = (char)(c + 32);
        if (c == '.') {
            if (!label || label > 63) return false;
            label = 0;
        } else {
            if (c <= 32 || c >= 127 || c == '/' || c == '\\' || c == ':' ||
                (c == '*' && (i != 0 || s[1] != '.'))) return false;
            label++;
        }
    }
    return label > 0 && label <= 63;
}
static bool valid_pattern(char *s, struct host_table *t) {
    size_t n = strlen(s);
    if (!n || n > 253) return false;
    if (fragment(s)) {
        char *literal = s + (*s == '*');
        if (n < 2 || s[n-2] == '.' || (*s == '*' && s[1] == '.')) return false;
        s[n-1] = 0;
        bool ok = !strchr(literal,'*') && valid_name(literal);
        s[n-1] = '*';
        if (ok) t->fragment_count++;
        return ok;
    }
    if (*s == '*' && s[1] != '.') {
        t->has_inclusive = true;
        return !strchr(s+1,'*') && strchr(s+1,'.') && valid_name(s+1);
    }
    return valid_name(s);
}
unsigned dns_ai_profile(const char *text) {
    if (*text < '0' || *text > '9') return DNS_AI_PROFILE_COUNT;
    unsigned profile = (unsigned)(*text++ - '0');
    while (*text >= '0' && *text <= '9' && profile && profile<DNS_AI_PROFILE_COUNT)
        profile = profile * 10U + (unsigned)(*text++ - '0');
    if (*text || profile >= DNS_AI_PROFILE_COUNT || (profile && !dns_ai_services(profile)))
        return DNS_AI_PROFILE_COUNT;
    return profile;
}
void hosts_free(struct host_table *table) {
    free(table->rows); free(table->meta); free(table->text);
    for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
        free(table->ai_routes[i]);
        for (unsigned j=0;j<AI_STANDBYS;j++) free(table->ai_standby[i][j]);
    }
    memset(table, 0, sizeof(*table));
}

int hosts_load(const char *path, struct host_table *out, char *error, size_t capacity) {
    struct host_table t = {0};
    if (!*path) { *out = t; return 0; }
    long size;
    if (!strcmp(path,"builtin")) {
        size=(long)smartdns_builtin_hosts_size;
        t.text=malloc((size_t)size+1);
        if (!t.text) return -1;
        memcpy(t.text,smartdns_builtin_hosts,(size_t)size);
    } else {
    FILE *file = fopen(path, "rb");
    if (!file) { snprintf(error, capacity, "cannot open HOSTS"); return -1; }
    if (fseek(file, 0, SEEK_END) || ftell(file) < 0) { fclose(file); return -1; }
    size = ftell(file);
    if (size > 64 * 1024 * 1024 || fseek(file, 0, SEEK_SET)) { fclose(file); return -1; }
    t.text = malloc((size_t)size + 1);
    if (!t.text) { fclose(file); return -1; }
    if (fread(t.text, 1, (size_t)size, file) != (size_t)size ||
        memchr(t.text, 0, (size_t)size)) { fclose(file); goto failed; }
    fclose(file);
    }
    t.text[size] = 0;
    if (size>=3 && !memcmp(t.text,"\xef\xbb\xbf",3)) {
        memmove(t.text,t.text+3,(size_t)size-3); size-=3; t.text[size]=0;
    }
    size_t rows_capacity = 0, meta_capacity = 0, lineno = 0;
    char *line_state, *line = strtok_r(t.text, "\n", &line_state);
    for (; line; line = strtok_r(NULL, "\n", &line_state)) {
        lineno++;
        char *state, *token = strtok_r(line, " \t\r", &state);
        if (!token) continue;
        if (!strcmp(token, "#")) {
            token = strtok_r(NULL, " \t\r", &state);
            if (!token) continue;
            if (!strcmp(token, "smartdns-disable-local")) {
                t.local_disabled = true;
                continue;
            }
            char kind = 0;
            if (!strcmp(token, "smartdns-owner")) kind = 'o';
            if (!strcmp(token, "smartdns-group")) kind = 'g';
            if (!strcmp(token, "smartdns-exclude")) kind = 'e';
            if (!strcmp(token, "smartdns-group-dns")) kind = 'u';
            if (!strcmp(token, "smartdns-group-ai")) kind = 'a';
            if (!strcmp(token, "smartdns-group-profile")) kind = 'r';
            if (!strcmp(token, "smartdns-profile")) kind = 'p';
            if (!kind) continue;
            char *name = strtok_r(NULL, " \t\r", &state);
            char *value = kind == 'e' ? "" : strtok_r(NULL, kind == 'p' ? "\r" : " \t\r", &state);
            if (!name || !value ||
                !((kind == 'g' || kind == 'e') ? valid_pattern(name,&t) : valid_name(name)) ||
                (kind == 'u' && strlen(value) >= 2048)) goto invalid;
            if (kind == 'a' || kind == 'u' || kind == 'r') t.has_group_routes = true;
            if (kind == 'a') {
                unsigned profile = dns_ai_profile(value);
                if (profile >= DNS_AI_PROFILE_COUNT) goto invalid;
                if (profile) dns_ai_profiles_add(&t.ai_profiles, profile);
            }
            if (t.meta_count >= 600003) goto invalid;
            if (t.meta_count == meta_capacity) {
                size_t next = meta_capacity ? meta_capacity * 2 : 128;
                void *p = realloc(t.meta, next * sizeof(*t.meta));
                if (!p) goto failed;
                t.meta = p; meta_capacity = next;
            }
            t.meta[t.meta_count++] = (struct host_meta){name, value, kind};
            continue;
        }
        if (*token == '#') continue;
        struct host_row row = {0};
        if (inet_pton(AF_INET, token, row.address) == 1) row.family = 4;
        else if (inet_pton(AF_INET6, token, row.address) == 1) row.family = 6;
        else goto invalid;
        bool any = false;
        while ((token = strtok_r(NULL, " \t\r", &state)) && *token != '#') {
            if (!valid_name(token) || t.count >= 1000000) goto invalid;
            any=true;
            size_t name_size=strlen(token);
            if (!strcmp(token,"localhost") || !strcmp(token,"broadcasthost") ||
                !strncmp(token,"ip6-",4) ||
                (name_size>10 && !strcmp(token+name_size-10,".localhost"))) continue;
            if (t.count == rows_capacity) {
                size_t next = rows_capacity ? rows_capacity * 2 : 256;
                void *p = realloc(t.rows, next * sizeof(*t.rows));
                if (!p) goto failed;
                t.rows = p; rows_capacity = next;
            }
            row.name = token; t.rows[t.count++] = row;
        }
        if (!any) goto invalid;
    }
    if (t.count > 1) qsort(t.rows, t.count, sizeof(*t.rows), row_compare);
    if (t.meta_count > 1) qsort(t.meta, t.meta_count, sizeof(*t.meta),
                                t.fragment_count ? load_compare : meta_compare);
    t.meta_count -= t.fragment_count;
    size_t unique = 0;
    for (size_t i = 0; i < t.count; i++) {
        if (unique && !row_compare(&t.rows[unique-1], &t.rows[i])) continue;
        t.rows[unique++] = t.rows[i];
    }
    t.count = unique;
    *out = t;
    return 0;
invalid:
    snprintf(error, capacity, "invalid HOSTS at line %zu", lineno);
failed:
    hosts_free(&t);
    return -1;
}

const char *hosts_metadata(const struct host_table *t, const char *name, char kind) {
    if (!t->meta_count) return NULL;
    struct host_meta key = {(char *)name, NULL, kind};
    const struct host_meta *found = bsearch(&key, t->meta, t->meta_count,
                                           sizeof(*t->meta), meta_compare);
    return found ? found->value : NULL;
}
static size_t lower(const struct host_table *t, const char *name) {
    size_t left = 0, right = t->count;
    while (left < right) {
        size_t mid = left + (right-left)/2;
        if (strcmp(t->rows[mid].name, name) < 0) left = mid + 1;
        else right = mid;
    }
    return left;
}
static const struct host_meta *find_rule(const struct host_table *t, const char *key, char kind) {
    struct host_meta search = {(char *)key,NULL,kind};
    const struct host_meta *found = bsearch(&search,t->meta,t->meta_count,sizeof(*t->meta),meta_compare);
    /* Imported HOSTS labels do not select a DNS route. */
    return found && kind == 'g' && !strncmp(found->value,"auto:",5) ? NULL : found;
}
static const struct host_meta *match_metadata(const struct host_table *t, const char *name, char kind) {
    if (t->meta_count) {
        const struct host_meta *found = find_rule(t,name,kind);
        if (found) return found;
        char pattern[DNS_MAX_NAME+2];
        size_t n = strlen(name);
        if (n >= DNS_MAX_NAME) return NULL;
        memcpy(pattern+2,name,n+1);
        for (char *suffix=pattern+2;;) {
            if (suffix != pattern+2) {
                suffix[-2] = '*';
                found = find_rule(t,suffix-2,kind);
                if (found) return found;
            }
            if (t->has_inclusive) {
                suffix[-1] = '*';
                found = find_rule(t,suffix-1,kind);
                if (found) return found;
            }
            char *dot = strchr(suffix,'.');
            if (!dot) break;
            suffix = dot+1;
        }
    }
    for (size_t i=0; i<t->fragment_count; i++) {
        const struct host_meta *rule = &t->meta[t->meta_count+i];
        if (rule->kind == kind && hosts_pattern_matches(rule->name,name)) return rule;
    }
    return NULL;
}
const char *hosts_exclusion(const struct host_table *t, const char *name) {
    const struct host_meta *match = match_metadata(t, name, 'e');
    return match ? match->name : NULL;
}
const char *hosts_route(const struct host_table *t, const char *name, const char **group) {
    if (!t->has_group_routes) return NULL;
    const struct host_meta *match = match_metadata(t, name, 'g');
    if (!match) return NULL;
    const char *profile = hosts_metadata(t, match->value, 'a');
    if (profile) {
        *group = match->value;
        const char *endpoint = t->ai_routes[dns_ai_profile(profile)];
        return endpoint ? endpoint : "";
    }
    if (hosts_metadata(t, match->value, 'r')) {
        *group = match->value;
        return ""; /* The caller selects from the group's named profile. */
    }
    const char *endpoint = hosts_metadata(t, match->value, 'u');
    if (endpoint) *group = match->value;
    return endpoint;
}
int hosts_answer(const struct host_table *t, const uint8_t *query, size_t length,
                 uint8_t *reply, size_t capacity, size_t *reply_length,
                 const char **rule, const char **exclusion) {
    struct dns_question q;
    *rule = NULL; *exclusion = NULL;
    if (dns_question(query, length, &q)) return -1;
    if (q.class_id != 1 || (dns_u16(query+2) & 0xf800)) return 0;
    bool marker = dns_service_marker(q.name);
    if (t->local_disabled && !marker) return 0;
    char pattern[DNS_MAX_NAME];
    if (!marker) *exclusion=hosts_exclusion(t,q.name);
    if (*exclusion) return 0;
    /* Apply probes use a fresh prefix to avoid the router's DNS cache. */
    if (marker && !strncmp(q.name, "check-", 6)) {
        char *suffix = strchr(q.name, '.');
        memmove(q.name, suffix+1, strlen(suffix+1)+1);
    }
    size_t index = lower(t, q.name);
    if (index >= t->count || strcmp(t->rows[index].name, q.name)) {
        if (marker) {
            /* A stale snapshot must never be confirmed by a wildcard or upstream. */
            if (capacity < q.end) return -1;
            memcpy(reply, query, q.end);
            dns_put16(reply+2, (dns_u16(query+2) & 0x0110) | 0x8083);
            memset(reply+6, 0, 6);
            *reply_length = q.end;
            *rule = "";
            return 1;
        }
        const char *candidate = q.name;
        for (;;) {
            const char *dot = strchr(candidate == q.name ? candidate : candidate+2, '.');
            if (!dot) return 0;
            /* dot can point into pattern during the next suffix lookup. */
            memmove(pattern+1, dot, strlen(dot)+1);
            pattern[0] = '*'; candidate = pattern;
            index = lower(t, candidate);
            if (index < t->count && !strcmp(t->rows[index].name, candidate)) break;
        }
    }
    if (q.type != 1 && q.type != 28 && q.type != 64 && q.type != 65 &&
        q.type != 5 && q.type != 255) return 0;
    if (capacity < q.end) return -1;
    *rule = t->rows[index].name;
    memcpy(reply, query, q.end);
    dns_put16(reply+2, (dns_u16(query+2) & 0x0110) | 0x8080);
    memset(reply+6, 0, 6);
    size_t pos = q.end;
    uint16_t count = 0;
    for (; index < t->count && !strcmp(t->rows[index].name, *rule); index++) {
        const struct host_row *row = &t->rows[index];
        uint16_t type = row->family == 4 ? 1 : 28;
        size_t size = row->family == 4 ? 4 : 16;
        if (q.type != type && q.type != 255) continue;
        if (pos + 12 + size > capacity) {
            dns_put16(reply+2, dns_u16(reply+2) | 0x0200);
            break;
        }
        dns_put16(reply+pos, 0xc00c);
        dns_put16(reply+pos+2, type); dns_put16(reply+pos+4, 1);
        dns_put32(reply+pos+6, 60); dns_put16(reply+pos+10, (uint16_t)size);
        memcpy(reply+pos+12, row->address, size);
        pos += 12+size; count++;
    }
    dns_put16(reply+6, count);
    *reply_length = pos;
    return 1;
}
