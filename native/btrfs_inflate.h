/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef BTRFS_INFLATE_H
#define BTRFS_INFLATE_H

/* Bounded RFC 1950/1951 decoder for hosted and firmware reads. Bits arrive
 * least significant first within a byte, but Huffman codes are transmitted
 * most significant bit first. Canonical codes need only counts and a sorted
 * symbol array, avoiding decoder allocations on the firmware path. */
typedef struct {
    const uint8_t *input;
    size_t bytes, bit;
    bool failed;
} InflateBits;

typedef struct {
    uint16_t count[16], symbols[288];
} InflateTree;

static unsigned inflate_bits(InflateBits *bits, unsigned count)
{
    unsigned result = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (bits->bit / 8 >= bits->bytes) {
            bits->failed = true;
            return 0;
        }
        result |= ((bits->input[bits->bit / 8] >> (bits->bit % 8)) & 1u) << i;
        ++bits->bit;
    }
    return result;
}

static bool inflate_tree(InflateTree *tree, const uint8_t *length, unsigned n,
                         bool require_complete)
{
    unsigned next[16] = {0}, used = 0;
    int space = 1;
    if (n > 288) return false;
    memset(tree->count, 0, sizeof(tree->count));
    for (unsigned i = 0; i < n; ++i)
        if (length[i]) {
            if (length[i] > 15) return false;
            ++tree->count[length[i]];
            ++used;
        }
    for (unsigned i = 1; i <= 15; ++i) {
        space = 2 * space - tree->count[i];
        if (space < 0)
            return false;
        next[i] = next[i - 1] + tree->count[i - 1];
    }
    if (space && (require_complete || (used && !(used == 1 && tree->count[1]))))
        return false;
    for (unsigned i = 0; i < n; ++i)
        if (length[i])
            tree->symbols[next[length[i]]++] = (uint16_t)i;
    return true;
}

static int inflate_symbol(InflateBits *bits, const InflateTree *tree)
{
    unsigned code = 0, first = 0, base = 0;
    for (unsigned length = 1; length <= 15; ++length) {
        code = 2 * code + inflate_bits(bits, 1);
        if (bits->failed)
            break;
        unsigned count = tree->count[length];
        if (code >= first && code - first < count)
            return tree->symbols[base + code - first];
        base += count;
        first = 2 * (first + count);
    }
    return -1;
}

static bool inflate_tables(InflateBits *bits, unsigned type, InflateTree *lit, InflateTree *dist)
{
    uint8_t lengths[320];
    if (type == 1) {
        memset(lengths, 8, 144);
        memset(lengths + 144, 9, 112);
        memset(lengths + 256, 7, 24);
        memset(lengths + 280, 8, 8);
        memset(lengths + 288, 5, 32);
        return inflate_tree(lit, lengths, 288, true) &&
               inflate_tree(dist, lengths + 288, 32, true);
    }
    static const uint8_t order[19] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    unsigned literals = 257 + inflate_bits(bits, 5);
    unsigned distances = 1 + inflate_bits(bits, 5);
    unsigned codes = 4 + inflate_bits(bits, 4);
    uint8_t alphabet[19] = {0};
    InflateTree repeats;
    if (literals > 286 || bits->failed)
        return false;
    for (unsigned i = 0; i < codes; ++i)
        alphabet[order[i]] = (uint8_t)inflate_bits(bits, 3);
    if (!inflate_tree(&repeats, alphabet, 19, true))
        return false;
    unsigned i = 0, total = literals + distances;
    while (i < total) {
        int symbol = inflate_symbol(bits, &repeats);
        if (symbol < 0 || (symbol == 16 && !i))
            return false;
        unsigned count = 1, value = (unsigned)symbol;
        if (symbol == 16) {
            count = 3 + inflate_bits(bits, 2);
            value = lengths[i - 1];
        } else if (symbol >= 17) {
            count = symbol == 17 ? 3 + inflate_bits(bits, 3) : 11 + inflate_bits(bits, 7);
            value = 0;
        }
        if (count > total - i || bits->failed)
            return false;
        memset(lengths + i, (int)value, count);
        i += count;
    }
    return lengths[256] && inflate_tree(lit, lengths, literals, false) &&
           inflate_tree(dist, lengths + literals, distances, false);
}

static int inflate_btrfs_extent(const uint8_t *input, size_t bytes, uint8_t *out,
                                size_t size, bool sector_padding)
{
    if (bytes < 6 || (input[0] & 15) != 8 || input[0] >> 4 > 7 ||
        (input[1] & 32) || ((unsigned)input[0] * 256 + input[1]) % 31)
        return IFS_FS_CORRUPT;
    unsigned window = 1u << (8 + (input[0] >> 4));
    InflateBits bits = {.input = input + 2, .bytes = bytes - 2};
    size_t written = 0;
    unsigned last;
    do {
        last = inflate_bits(&bits, 1);
        unsigned type = inflate_bits(&bits, 2);
        if (type == 3 || bits.failed)
            return IFS_FS_CORRUPT;
        if (!type) {
            bits.bit = (bits.bit + 7) & ~(size_t)7;
            unsigned length = inflate_bits(&bits, 16);
            if (inflate_bits(&bits, 16) != (length ^ 65535u) || bits.failed ||
                length > size - written || length > bits.bytes - bits.bit / 8)
                return IFS_FS_CORRUPT;
            memcpy(out + written, bits.input + bits.bit / 8, length);
            bits.bit += length * 8u;
            written += length;
            continue;
        }
        InflateTree lit, dist;
        if (!inflate_tables(&bits, type, &lit, &dist))
            return IFS_FS_CORRUPT;
        for (;;) {
            int symbol = inflate_symbol(&bits, &lit);
            if (symbol < 0 || symbol > 285)
                return IFS_FS_CORRUPT;
            if (symbol == 256)
                break;
            if (symbol < 256) {
                if (written == size)
                    return IFS_FS_CORRUPT;
                out[written++] = (uint8_t)symbol;
                continue;
            }
            static const uint16_t base[] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,
                31,35,43,51,59,67,83,99,115,131,163,195,227,258};
            unsigned index = (unsigned)symbol - 257;
            unsigned extra = index < 8 || index == 28 ? 0 : index / 4 - 1;
            unsigned length = base[index] + inflate_bits(&bits, extra);
            int d = inflate_symbol(&bits, &dist);
            if (d < 0 || d > 29)
                return IFS_FS_CORRUPT;
            extra = d < 4 ? 0 : (unsigned)d / 2 - 1;
            unsigned distance = d < 4 ? (unsigned)d + 1 :
                1 + ((2u + ((unsigned)d & 1u)) << extra) + inflate_bits(&bits, extra);
            if (bits.failed || distance > window || distance > written || length > size - written)
                return IFS_FS_CORRUPT;
            while (length--) {
                out[written] = out[written - distance];
                ++written;
            }
        }
    } while (!last);
    size_t trailer = (bits.bit + 7) / 8;
    if (written != size || bits.bytes - trailer < 4 ||
        (!sector_padding && bits.bytes - trailer != 4))
        return IFS_FS_CORRUPT;
    uint32_t a = 1, b = 0;
    for (size_t i = 0; i < size; ++i) {
        a = (a + out[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return infiltratr_load_be32(bits.input + trailer) == ((b << 16) | a)
        ? IFS_FS_OK : IFS_FS_CORRUPT;
}
#endif
