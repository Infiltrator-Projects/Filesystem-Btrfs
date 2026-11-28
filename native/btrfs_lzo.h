/* SPDX-License-Identifier: GPL-3.0-or-later
 * Btrfs LZO framing and LZO1X sector decoding for both Common V2 profiles.
 */
#ifndef BTRFS_LZO_H
#define BTRFS_LZO_H

/* A zero length field extends through successive zero bytes, each worth
 * 255, and ends at the first nonzero byte. Input is bounded to 128 KiB. */
static bool lzo_length(const uint8_t **cursor, const uint8_t *end, unsigned field,
                       unsigned mask, size_t *length)
{
    if (field) {
        *length = field;
        return true;
    }
    *length = mask;
    while (*cursor < end) {
        unsigned byte = *(*cursor)++;
        *length += byte ? byte : 255u;
        if (byte)
            return true;
    }
    return false;
}

static bool lzo_sector(const uint8_t *p, size_t bytes, uint8_t *out, size_t size)
{
    const uint8_t *end = p + bytes;
    size_t used = 0, literals = 0;
    unsigned state = 0;
    if (!bytes)
        return false;
    if (*p > 17)
        literals = *p++ - 17;
    for (;;) {
        if (literals) {
            if (literals > (size_t)(end - p) || literals > size - used)
                return false;
            memcpy(out + used, p, literals);
            used += literals;
            p += literals;
            state = literals >= 4 ? 4u : (unsigned)literals;
            literals = 0;
        }
        if (p == end)
            return false;
        unsigned token = *p++, tail;
        size_t distance, length;
        if (token < 16 && !state) {
            if (!lzo_length(&p, end, token, 15, &literals))
                return false;
            literals += 3;
            continue;
        }
        if (token < 16 || token >= 64) {
            if (p == end)
                return false;
            tail = token & 3u;
            if (token >= 64) {
                length = (token >> 5) + 1u;
                distance = 1u + ((token >> 2) & 7u) + ((unsigned)*p++ << 3);
            } else {
                length = state == 4 ? 3u : 2u;
                distance = 1u + (token >> 2) + ((unsigned)*p++ << 2);
                if (state == 4)
                    distance += 2048;
            }
        } else {
            unsigned mask = token >= 32 ? 31u : 7u;
            if (!lzo_length(&p, end, token & mask, mask, &length) || end - p < 2)
                return false;
            unsigned word = infiltratr_load_le16(p);
            p += 2;
            tail = word & 3u;
            distance = word >> 2;
            if (token < 32) {
                distance += (token & 8u) << 11;
                if (!distance)
                    return length == 1 && p == end && used == size;
                distance += 16384;
            } else {
                ++distance;
            }
            length += 2;
        }
        if (distance > used || length > size - used)
            return false;
        while (length--) {
            out[used] = out[used - distance];
            ++used;
        }
        state = 0;
        literals = tail;
    }
}

static int lzo_btrfs_extent(const uint8_t *input, size_t bytes, uint8_t *out,
                            size_t size, unsigned sector, bool regular)
{
    if (bytes < 8)
        return IFS_FS_CORRUPT;
    size_t total = infiltratr_load_le32(input);
    if (total < 8 || total > bytes ||
        (regular ? bytes - total >= sector : total != bytes || size > sector))
        return IFS_FS_CORRUPT;
    size_t pos = 4, used = 0;
    while (used < size) {
        if (total - pos < 4)
            return IFS_FS_CORRUPT;
        unsigned segment = infiltratr_load_le32(input + pos);
        pos += 4;
        size_t amount = size - used < sector ? size - used : sector;
        if (segment > total - pos || !lzo_sector(input + pos, segment, out + used, amount))
            return IFS_FS_CORRUPT;
        used += amount;
        pos += segment;
        size_t left = sector - pos % sector;
        if (regular && pos < total && left < 4) {
            if (left > total - pos)
                return IFS_FS_CORRUPT;
            while (left--)
                if (input[pos++])
                    return IFS_FS_CORRUPT;
        }
    }
    return pos == total ? IFS_FS_OK : IFS_FS_CORRUPT;
}
#endif
