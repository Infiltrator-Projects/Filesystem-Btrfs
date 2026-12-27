/* SPDX-License-Identifier: GPL-3.0-or-later
 * Dictionary-free Zstandard frames for Btrfs (RFC 8878). The hosted and
 * boot readers use the same bounded workspace and single-frame parser.
 */
#include "btrfs_codec.h"
#include "btrfs_reader.h"
#include <infiltratr/endian.h>
#include <string.h>

typedef struct {
    const uint8_t *p, *end;
} Input;
typedef struct {
    const uint8_t *p;
    size_t pos, limit;
    bool failed;
} Bits;
typedef struct {
    BtTable seq[3], weights;
    uint32_t recent[3];
    unsigned depth;
    uint16_t prefix[2048];
    uint8_t literals[BT_UNIT];
} Decoder;

size_t bt_zstd_space(void) { return sizeof(Decoder); }

static unsigned highest(unsigned n)
{
    unsigned i = 0;
    while (n > 1) { n >>= 1; ++i; }
    return i;
}

static bool take(Input *s, size_t n, const uint8_t **p)
{
    if (n > (size_t)(s->end - s->p)) return false;
    *p = s->p;
    s->p += n;
    return true;
}

static uint32_t field(const uint8_t *p, size_t bit, unsigned count)
{
    if (!count) return 0;
    unsigned shift = bit & 7;
    uint64_t word = 0;
    for (unsigned i = 0; i * 8 < count + shift; ++i)
        word |= (uint64_t)p[bit / 8 + i] << (8 * i);
    return (uint32_t)(word >> shift) & (UINT32_MAX >> (32 - count));
}

static unsigned forward(Bits *b, unsigned n)
{
    if (n > b->limit - b->pos) { b->failed = true; return 0; }
    b->pos += n;
    return field(b->p, b->pos - n, n);
}

static bool backwards(Bits *b, const uint8_t *p, size_t bytes)
{
    if (!bytes || !p[bytes - 1]) return false;
    *b = (Bits){p, 8 * (bytes - 1) + highest(p[bytes - 1]), 0, false};
    return true;
}

static unsigned pop(Bits *b, unsigned n)
{
    if (n > b->pos) { b->failed = true; return 0; }
    b->pos -= n;
    return field(b->p, b->pos, n);
}

/* Normalized frequencies sum to exactly the state count. Negative
 * entries occupy the highest available cells in descending order. */
static void spread(BtTable *t, const int16_t *freq, unsigned n, unsigned log)
{
    const unsigned size = 1u << log, stride = size / 2 + size / 8 + 3;
    unsigned high = size, pos = 0;
    uint16_t next[53];
    for (unsigned i = 0; i < n; ++i) {
        if (freq[i] < 0) t->row[--high].symbol = (uint8_t)i;
        next[i] = freq[i] < 0 ? 1 : (uint16_t)freq[i];
    }
    for (unsigned i = 0; i < n; ++i) {
        for (int j = 0; j < freq[i]; ++j) {
            t->row[pos].symbol = (uint8_t)i;
            do { pos = (pos + stride) & (size - 1); } while (pos >= high);
        }
    }
    for (unsigned i = 0; i < size; ++i) {
        BtCell *c = &t->row[i];
        unsigned rank = next[c->symbol]++;
        c->bits = (uint8_t)(log - highest(rank));
        c->first = (uint16_t)((rank << c->bits) - size);
    }
    t->log = log;
    t->valid = true;
}

/* RFC 8878 section 3.1.1.3.2.2 defines these wire-format frequencies. */
void bt_default_table(BtTable *t, unsigned kind)
{
    static const int16_t literal[36] = {
        4,3,2,2,2,2,2,2,2,2,2,2,2,1,1,1, 2,2,2,2,2,2,2,2,2,3,2,1,1,1,1,1,-1,-1,-1,-1
    };
    static const int16_t match[53] = {
        1,4,3,2,2,2,2,2,2,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
        1,1,1,1,1,1,1,1,1,1,1,1,1,1,-1,-1, -1,-1,-1,-1,-1
    };
    static const int16_t offset[29] = {
        1,1,1,1,1,1,2,2,2,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,-1,-1,-1,-1,-1
    };
    if (kind == BT_LL) spread(t, literal, 36, 6);
    else if (kind == BT_OF) spread(t, offset, 29, 5);
    else spread(t, match, 53, 6);
}

unsigned bt_length_base(unsigned kind, unsigned code, unsigned *bits)
{
    static const uint8_t ll[] = {16,18,20,22,24,28,32,40,48};
    static const uint8_t ml[] = {35,37,39,41,43,47,51,59,67,83,99};
    static const uint8_t extra[] = {1,1,1,1,2,2,3,3,4,4,5};
    unsigned start = kind == BT_LL ? 16 : 32, bias = kind == BT_LL ? 0 : 3;
    if (code < start) { *bits = 0; return code + bias; }
    unsigned i = code - start;
    if (i < (kind == BT_LL ? sizeof(ll) : sizeof(ml))) {
        *bits = extra[i];
        return kind == BT_LL ? ll[i] : ml[i];
    }
    *bits = code - (kind == BT_LL ? 19 : 36);
    return (1u << *bits) + bias;
}

static bool distribution(Input *s, BtTable *t, unsigned symbols, unsigned max_log)
{
    Bits b = {s->p, 0, (size_t)(s->end - s->p) * 8, false};
    int16_t freq[53] = {0};
    unsigned log = 5 + forward(&b, 4);
    if (b.failed || log > max_log) return false;
    unsigned left = 1u << log, n = 0;
    while (left) {
        if (n >= symbols) return false;
        unsigned width = highest(left + 1);
        unsigned short_count = (2u << width) - (left + 2);
        unsigned value = forward(&b, width);
        if (value >= short_count && forward(&b, 1))
            value += (1u << width) - short_count;
        unsigned slots = value ? value - 1 : 1;
        if (b.failed || slots > left) return false;
        freq[n++] = (int16_t)((int)value - 1);
        left -= slots;
        if (!slots) {
            unsigned run;
            do {
                run = forward(&b, 2);
                if (b.failed || run > symbols - n) return false;
                n += run;
            } while (run == 3);
        }
    }
    s->p += (b.pos + 7) / 8;
    spread(t, freq, n, log);
    return true;
}

static bool weight_stream(Input s, BtTable *table, uint8_t *weights, unsigned *n)
{
    Bits b;
    if (!distribution(&s, table, 12, 6) ||
        !backwards(&b, s.p, (size_t)(s.end - s.p))) return false;
    unsigned state[2];
    state[0] = pop(&b, table->log);
    state[1] = pop(&b, table->log);
    if (b.failed) return false;
    for (unsigned i = 0; i < 254; ++i) {
        unsigned lane = i & 1;
        BtCell c = table->row[state[lane]];
        weights[i] = c.symbol;
        if (c.bits > b.pos) {
            weights[i + 1] = table->row[state[1 - lane]].symbol;
            *n = i + 2;
            return true;
        }
        state[lane] = c.first + pop(&b, c.bits);
    }
    return false;
}

static bool huffman(Input *s, Decoder *d)
{
    uint8_t weight[256];
    unsigned n, sum = 0;
    const uint8_t *p;
    if (!take(s, 1, &p)) return false;
    unsigned header = *p;
    if (header >= 128) {
        n = header - 127;
        if (!take(s, (n + 1) / 2, &p)) return false;
        for (unsigned i = 0; i < n; ++i)
            weight[i] = (p[i / 2] >> (i & 1 ? 0 : 4)) & 15;
    } else {
        if (!take(s, header, &p) ||
            !weight_stream((Input){p, p + header}, &d->weights, weight, &n)) return false;
    }
    for (unsigned i = 0; i < n; ++i) {
        if (weight[i] > 11) return false;
        if (weight[i]) sum += 1u << (weight[i] - 1);
    }
    if (!sum || sum >= 2048) return false;
    d->depth = highest(sum) + 1;
    unsigned missing = (1u << d->depth) - sum;
    if (missing & (missing - 1)) return false;
    weight[n++] = (uint8_t)(highest(missing) + 1);
    unsigned index = 0;
    for (unsigned w = 1; w <= d->depth; ++w) {
        unsigned length = d->depth + 1 - w;
        for (unsigned i = 0; i < n; ++i) {
            if (weight[i] != w) continue;
            for (unsigned j = 0; j < (1u << (w - 1)); ++j)
                d->prefix[index++] = (uint16_t)((length << 8) | i);
        }
        if (w == 1 && (index < 2 || (index & 1))) return false;
    }
    return index == (1u << d->depth);
}

static bool literal_stream(const Decoder *d, const uint8_t *src, size_t size,
                           uint8_t *out, unsigned n)
{
    Bits b;
    if (!backwards(&b, src, size)) return false;
    for (unsigned i = 0; i < n; ++i) {
        unsigned width = b.pos < d->depth ? (unsigned)b.pos : d->depth;
        unsigned entry = d->prefix[field(b.p, b.pos - width, width) << (d->depth - width)];
        if ((entry >> 8) > b.pos) return false;
        b.pos -= entry >> 8;
        out[i] = (uint8_t)entry;
    }
    return b.pos == 0;
}

static bool literals(Input *s, Decoder *d, unsigned *n, unsigned limit)
{
    const uint8_t *p;
    if (s->p == s->end) return false;
    unsigned type = *s->p & 3, fmt = (*s->p >> 2) & 3;
    if (type <= 1) {
        unsigned bytes = fmt == 3 ? 3 : fmt == 1 ? 2 : 1;
        if (!take(s, bytes, &p)) return false;
        *n = field(p, 0, bytes * 8) >> (bytes == 1 ? 3 : 4);
        if (*n > limit || !take(s, type ? 1 : *n, &p)) return false;
        if (type) memset(d->literals, *p, *n);
        else memcpy(d->literals, p, *n);
        return true;
    }
    unsigned width = fmt < 2 ? 10 : fmt == 2 ? 14 : 18;
    if (!take(s, (4 + width * 2) / 8, &p)) return false;
    *n = field(p, 4, width);
    unsigned packed = field(p, 4 + width, width);
    if (*n > limit || !take(s, packed, &p)) return false;
    Input stream = {p, p + packed};
    if ((type == 2 && !huffman(&stream, d)) || !d->depth) return false;
    if (!fmt) return literal_stream(d, stream.p, (size_t)(stream.end-stream.p), d->literals, *n);
    const uint8_t *sizes;
    unsigned part = (*n + 3) / 4;
    if (*n < 6 || part * 3 > *n || !take(&stream, 6, &sizes)) return false;
    for (unsigned i = 0; i < 4; ++i) {
        size_t len = i == 3 ? (size_t)(stream.end-stream.p) : infiltratr_load_le16(sizes + i * 2);
        if (!take(&stream, len, &p) ||
            !literal_stream(d, p, len, d->literals + i * part, i == 3 ? *n - 3 * part : part))
            return false;
    }
    return true;
}

static bool mode_table(Input *s, BtTable *t, unsigned kind, unsigned mode)
{
    const unsigned alphabet[] = {36,32,53};
    if (mode == 0) bt_default_table(t, kind);
    if (mode == 1) {
        if (s->p == s->end || *s->p >= alphabet[kind]) return false;
        t->log = 0;
        t->row[0] = (BtCell){0, *s->p++, 0};
        t->valid = true;
    }
    if (mode == 2) return distribution(s, t, alphabet[kind], kind == BT_OF ? 8 : 9);
    return t->valid;
}

static unsigned distance_for(uint32_t *rep, unsigned value, unsigned literals_count)
{
    if (value <= 3) {
        unsigned index = value - 1 + !literals_count;
        if (!index) return rep[0];
        value = index == 3 ? rep[0] - 1 : rep[index];
        if (index > 1) rep[2] = rep[1];
    } else {
        value -= 3;
        rep[2] = rep[1];
    }
    rep[1] = rep[0];
    return rep[0] = value;
}

static bool compressed(Input s, Decoder *d, uint8_t *out, unsigned *used,
                       unsigned end, unsigned window)
{
    unsigned lit, at = 0;
    const uint8_t *p;
    if (!literals(&s, d, &lit, end - *used) || !take(&s, 1, &p)) return false;
    unsigned count = *p;
    if (count == 255) {
        if (!take(&s, 2, &p)) return false;
        count = 0x7f00u + infiltratr_load_le16(p);
    } else if (count >= 128) {
        if (!take(&s, 1, &p)) return false;
        count = ((count - 128) << 8) + *p;
    }
    if (count > (end - *used - lit) / 3) return false;
    if (count) {
        if (!take(&s, 1, &p) || (*p & 3)) return false;
        unsigned modes = *p, state[3];
        for (unsigned i = 0; i < 3; ++i)
            if (!mode_table(&s, &d->seq[i], i, (modes >> (6 - 2*i)) & 3)) return false;
        Bits b;
        if (!backwards(&b, s.p, (size_t)(s.end - s.p))) return false;
        for (unsigned i = 0; i < 3; ++i) state[i] = pop(&b, d->seq[i].log);
        if (b.failed) return false;
        while (count--) {
            BtCell l = d->seq[BT_LL].row[state[BT_LL]];
            BtCell o = d->seq[BT_OF].row[state[BT_OF]];
            BtCell m = d->seq[BT_ML].row[state[BT_ML]];
            unsigned offset = (1u << o.symbol) + pop(&b, o.symbol);
            unsigned bits, length = bt_length_base(BT_ML, m.symbol, &bits);
            length += pop(&b, bits);
            unsigned copy = bt_length_base(BT_LL, l.symbol, &bits);
            copy += pop(&b, bits);
            if (b.failed || copy > lit - at || copy > end - *used) return false;
            memcpy(out + *used, d->literals + at, copy);
            *used += copy;
            at += copy;
            unsigned distance = distance_for(d->recent, offset, copy);
            if (!distance || distance > *used || distance > window || length > end - *used)
                return false;
            while (length--) {
                out[*used] = out[*used - distance];
                ++*used;
            }
            if (count) {
                state[BT_LL] = l.first + pop(&b, l.bits);
                state[BT_ML] = m.first + pop(&b, m.bits);
                state[BT_OF] = o.first + pop(&b, o.bits);
                if (b.failed) return false;
            }
        }
        if (b.pos) return false;
    } else if (s.p != s.end) return false;
    if (lit - at > end - *used) return false;
    memcpy(out + *used, d->literals + at, lit - at);
    *used += lit - at;
    return true;
}

bool bt_zstd_decode(const uint8_t *src, size_t size, uint8_t *out, size_t wanted,
                    unsigned padding_limit, void *workspace)
{
    if (!size || size > BT_UNIT || !wanted || wanted > BT_UNIT || !workspace) return false;
    Input s = {src, src + size};
    Decoder *d = workspace;
    const uint8_t *p;
    if (!take(&s, 5, &p) || infiltratr_load_le32(p) != 0xfd2fb528u || (p[4] & 8)) return false;
    unsigned descriptor = p[4], single = descriptor & 32, window = (unsigned)wanted;
    if (!single) {
        if (!take(&s, 1, &p) || (*p >> 3) > 7) return false;
        unsigned base = 1024u << (*p >> 3);
        window = base + (base / 8) * (*p & 7);
        if (window > BT_UNIT) return false;
    }
    unsigned dict = descriptor & 3;
    if (dict) {
        unsigned bytes = 1u << (dict - 1);
        if (!take(&s, bytes, &p)) return false;
        for (unsigned i = 0; i < bytes; ++i) if (p[i]) return false;
    }
    unsigned flag = descriptor >> 6;
    if (flag || single) {
        unsigned bytes = 1u << flag;
        if (!take(&s, bytes, &p)) return false;
        uint64_t declared = 0;
        for (unsigned i = 0; i < bytes; ++i) declared |= (uint64_t)p[i] << (8*i);
        if (declared + (bytes == 2 ? 256u : 0u) != wanted) return false;
    }
    d->recent[0] = 1; d->recent[1] = 4; d->recent[2] = 8;
    d->depth = 0;
    for (unsigned i = 0; i < 3; ++i) d->seq[i].valid = false;
    unsigned used = 0, last;
    do {
        if (!take(&s, 3, &p)) return false;
        unsigned header = field(p, 0, 24), type = (header >> 1) & 3, bytes = header >> 3;
        last = header & 1;
        if (type == 3 || bytes > window || !take(&s, type == 1 ? 1 : bytes, &p)) return false;
        if (type == 2) {
            unsigned end = used + window < wanted ? used + window : (unsigned)wanted;
            if (!compressed((Input){p,p + bytes}, d, out, &used, end, window)) return false;
        } else {
            if (bytes > wanted - used) return false;
            if (type) memset(out + used, *p, bytes);
            else memcpy(out + used, p, bytes);
            used += bytes;
        }
    } while (!last);
    if (used != wanted) return false;
    if (descriptor & 4) {
        uint8_t digest[32];
        if (!take(&s, 4, &p)) return false;
        btrfs_digest(1, out, used, digest);
        if (memcmp(p, digest, 4)) return false;
    }
    return (size_t)(s.end - s.p) < padding_limit;
}
