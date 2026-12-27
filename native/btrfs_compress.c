/* SPDX-License-Identifier: GPL-3.0-or-later
 * Bounded LZ matching for 128 KiB Btrfs extents. Each codec writes
 * directly to the reserved extent. A full buffer selects uncompressed
 * storage without changing either the original data or its allocation.
 */
#include "btrfs_codec.h"
#include <infiltratr/endian.h>
#include <string.h>

typedef struct { unsigned start, length, distance; } Match;
typedef struct { unsigned head[16384]; } Finder;
typedef struct {
    uint8_t *out;
    unsigned size, used, value, bits;
    bool full;
} Writer;

static void byte(Writer *w, unsigned value)
{
    if (w->used >= w->size) w->full = true;
    else w->out[w->used++] = (uint8_t)value;
}

static void append(Writer *w, const uint8_t *p, unsigned n)
{
    if (n > w->size - w->used) { w->full = true; return; }
    memcpy(w->out + w->used, p, n);
    w->used += n;
}

static void bits(Writer *w, unsigned x, unsigned n)
{
    w->value |= (x & ((1u << n) - 1)) << w->bits;
    w->bits += n;
    while (w->bits >= 8) {
        byte(w, w->value);
        w->bits -= 8;
        w->value >>= 8;
    }
}

static void align_byte(Writer *w)
{
    if (w->bits) bits(w, 0, 8 - w->bits);
}

static unsigned remember(Finder *f, const uint8_t *src, unsigned i)
{
    unsigned key = (infiltratr_load_le32(src + i) * UINT32_C(2654435761)) >> 18;
    unsigned old = f->head[key];
    f->head[key] = i + 1;
    return old;
}

static Match find(Finder *f, const uint8_t *src, unsigned i, unsigned end,
                  unsigned window, unsigned longest)
{
    for (; i + 4 <= end; ++i) {
        unsigned pos = remember(f, src, i);
        if (!pos || i + 1 - pos > window) continue;
        unsigned a = pos - 1;
        if (infiltratr_load_le32(src + a) != infiltratr_load_le32(src + i)) continue;
        unsigned n = 4;
        while (n < longest && i + n < end && src[a + n] == src[i + n]) ++n;
        for (unsigned j = i + 1; j < i + n && j + 4 <= end; ++j) remember(f, src, j);
        return (Match){i,n,i-a};
    }
    return (Match){end,0,0};
}

static void code(Writer *w, unsigned x, unsigned count)
{
    unsigned r = 0;
    for (unsigned i = 0; i < count; ++i) {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    bits(w, r, count);
}

static void symbol(Writer *w, unsigned x)
{
    if (x < 144) code(w, x + 48, 8);
    else if (x < 256) code(w, x - 144 + 400, 9);
    else if (x < 280) code(w, x - 256, 7);
    else code(w, x - 280 + 192, 8);
}

/* RFC 1950 framing with an RFC 1951 fixed-code block. */
static void deflate_extent(Writer *w, Finder *f, const uint8_t *p, unsigned n)
{
    static const uint16_t length[] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,
        31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    byte(w, 0x78);
    byte(w, 0x01);
    bits(w, 3, 3);
    memset(f, 0, sizeof(*f));
    for (unsigned at = 0; at < n && !w->full;) {
        Match m = find(f, p, at, n, 32768, 258);
        while (at < m.start) symbol(w, p[at++]);
        if (!m.length) break;
        unsigned i = 0;
        while (i < 28 && length[i + 1] <= m.length) ++i;
        symbol(w, 257 + i);
        bits(w, m.length - length[i], i < 8 || i == 28 ? 0 : i / 4 - 1);
        unsigned d = m.distance - 1, shift = 0;
        while ((d >> shift) > 3) ++shift;
        code(w, 2 * shift + (d >> shift), 5);
        bits(w, d, shift);
        at += m.length;
    }
    symbol(w, 256);
    align_byte(w);
    unsigned a = 1, b = 0;
    for (unsigned i = 0; i < n; ++i) {
        a = (a + p[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    byte(w, b >> 8); byte(w, b); byte(w, a >> 8); byte(w, a);
}

static void extended(Writer *w, unsigned n)
{
    while (n > 255) { byte(w, 0); n -= 255; }
    byte(w, n);
}

/* LZO1X M3 matches and one independent bitstream per Btrfs sector.
 * The bottom two bits of each previous offset hold short literal tails. */
static void lzo_extent(Writer *w, Finder *f, const uint8_t *p, unsigned n, unsigned sector)
{
    w->used = 4;
    for (unsigned base = 0; base < n; base += sector) {
        if (w->size - w->used < 4) { w->full = true; return; }
        unsigned header = w->used, tail = 0;
        w->used += 4;
        memset(f, 0, sizeof(*f));
        for (unsigned at = 0; at < sector;) {
            Match m = find(f, p + base, at, sector, 16384, sector);
            unsigned count = m.start - at;
            if (!at && count <= 238) byte(w, 17 + count);
            else if (count < 4) w->out[tail] |= (uint8_t)count;
            else if (count <= 18) byte(w, count - 3);
            else { byte(w, 0); extended(w, count - 18); }
            append(w, p + base + at, count);
            if (w->full || !m.length) break;
            if (m.length <= 33) byte(w, 32 + m.length - 2);
            else { byte(w, 32); extended(w, m.length - 33); }
            tail = w->used;
            byte(w, (m.distance - 1) << 2);
            byte(w, (m.distance - 1) >> 6);
            if (w->full) return;
            at = m.start + m.length;
        }
        byte(w, 17); byte(w, 0); byte(w, 0);
        if (w->full) return;
        infiltratr_store_le32(w->out + header, w->used - header - 4);
        unsigned left = sector - w->used % sector;
        if (left < 4) while (left--) byte(w, 0);
        if (w->full) return;
    }
    infiltratr_store_le32(w->out, w->used);
}

enum { CHUNK = 32768 };
typedef struct {
    Finder finder;
    BtTable table[3];
    Match seq[CHUNK / 4];
} ZWriter;

/* Walk each standard decoding table backwards. A symbol's intervals
 * partition the state space, so exactly one predecessor can be used. */
static unsigned predecessor(Writer *w, const BtTable *table, unsigned symbol,
                            unsigned next, bool last)
{
    for (unsigned i = 0; i < (1u << table->log); ++i) {
        BtCell cell = table->row[i];
        if (cell.symbol != symbol) continue;
        if (last) return i;
        if (next >= cell.first && next - cell.first < (1u << cell.bits)) {
            bits(w, next - cell.first, cell.bits);
            return i;
        }
    }
    w->full = true;
    return 0;
}

static unsigned length_code(unsigned kind, unsigned size, unsigned *base, unsigned *extra)
{
    unsigned lo = 0, hi = kind == BT_LL ? 36 : 53;
    while (hi - lo > 1) {
        unsigned mid = (hi + lo) / 2;
        if (bt_length_base(kind, mid, extra) > size) hi = mid;
        else lo = mid;
    }
    *base = bt_length_base(kind, lo, extra);
    return lo;
}

static void sequences(Writer *w, const ZWriter *z, unsigned count)
{
    if (count >= 128) byte(w, 128 + (count >> 8));
    byte(w, count);
    if (!count) return;
    byte(w, 0); /* predefined distributions */
    unsigned ll = 0, ml = 0, of = 0;
    for (unsigned i = count; i && !w->full; --i) {
        Match m = z->seq[i - 1];
        unsigned lb, le, mb, me, oc = 0;
        unsigned lc = length_code(BT_LL, m.start, &lb, &le);
        unsigned mc = length_code(BT_ML, m.length, &mb, &me);
        unsigned distance = m.distance + 3;
        for (unsigned n = distance; n > 1; n >>= 1) ++oc;
        of = predecessor(w, &z->table[BT_OF], oc, of, i == count);
        ml = predecessor(w, &z->table[BT_ML], mc, ml, i == count);
        ll = predecessor(w, &z->table[BT_LL], lc, ll, i == count);
        bits(w, m.start - lb, le);
        bits(w, m.length - mb, me);
        bits(w, distance, oc);
    }
    bits(w, ml, 6);
    bits(w, of, 5);
    bits(w, ll, 6);
    bits(w, 1, 1);
    align_byte(w);
}

static void store24(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
}

/* Single-segment frames. Keep the match history across blocks and
 * use raw blocks for locally incompressible regions. */
static void zstd_extent(Writer *w, ZWriter *z, const uint8_t *p, unsigned n)
{
    memset(&z->finder, 0, sizeof(z->finder));
    for (unsigned i = 0; i < 3; ++i) bt_default_table(&z->table[i], i);
    infiltratr_store_le32(w->out, 0xfd2fb528u);
    w->out[4] = 0xa0;
    infiltratr_store_le32(w->out + 5, n);
    w->used = 9;
    for (unsigned first = 0; first < n; first += CHUNK) {
        unsigned end = n - first < CHUNK ? n : first + CHUNK;
        if (w->size - w->used < 6) { w->full = true; return; }
        unsigned header = w->used, count = 0;
        w->used += 6;
        for (unsigned at = first; at < end;) {
            Match m = find(&z->finder, p, at, end, BT_UNIT, CHUNK);
            append(w, p + at, m.start - at);
            if (w->full || !m.length) break;
            z->seq[count++] = (Match){m.start - at, m.length, m.distance};
            at = m.start + m.length;
        }
        store24(w->out + header + 3, ((w->used - header - 6) << 4) | 12);
        sequences(w, z, count);
        unsigned type = 2;
        if (w->full || w->used - header - 3 >= end - first) {
            type = 0;
            w->used = header + 3;
            w->full = false;
            append(w, p + first, end - first);
            if (w->full) return;
        }
        store24(w->out + header, ((w->used - header - 3) << 3) | (type << 1) | (end == n));
    }
}

size_t bt_encoder_space(unsigned codec)
{
    return codec == 3 ? sizeof(ZWriter) : sizeof(Finder);
}

size_t bt_encode(unsigned codec, const uint8_t *plain, unsigned bytes,
                 unsigned sector, uint8_t *out, void *workspace)
{
    if (!workspace || sector < 4096 || (sector & (sector - 1)) ||
        bytes <= sector || bytes > BT_UNIT || bytes % sector) return 0;
    Writer w = {.out = out, .size = bytes};
    if (codec == 1) deflate_extent(&w, workspace, plain, bytes);
    else if (codec == 2) lzo_extent(&w, workspace, plain, bytes, sector);
    else if (codec == 3) zstd_extent(&w, workspace, plain, bytes);
    return w.full ? 0 : w.used;
}
