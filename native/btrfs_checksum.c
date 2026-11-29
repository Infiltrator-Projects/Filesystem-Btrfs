/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "btrfs_reader.h"
#include <infiltratr/endian.h>
#include <string.h>
#include "btrfs_sha256.h"
#include "btrfs_blake2.h"

static uint32_t crc32c_update(uint32_t crc, const uint8_t *data, size_t length)
{
    for (size_t index = 0U; index < length; ++index) {
        crc ^= data[index];
        for (unsigned bit = 0U; bit < 8U; ++bit) {
            const uint32_t mask = (uint32_t)(0U - (crc & 1U));
            crc = (crc >> 1U) ^ (UINT32_C(0x82f63b78) & mask);
        }
    }
    return crc;
}

uint32_t btrfs_crc32c(const uint8_t *data, size_t length)
{
    return ~crc32c_update(UINT32_MAX, data, length);
}

uint32_t btrfs_name_hash(const uint8_t *name, size_t length)
{
    return crc32c_update(UINT32_MAX - 1u, name, length);
}

bool btrfs_checksum_valid(const uint8_t *block, size_t length)
{
    if (length < 32U)
        return false;
    return infiltratr_load_le32(block) == btrfs_crc32c(block + 32U, length - 32U);
}

/* Btrfs checksum type 1 is seed-zero XXH64, stored little endian. */
#define XX_P1 UINT64_C(11400714785074694791)
#define XX_P2 UINT64_C(14029467366897019727)
#define XX_P3 UINT64_C(1609587929392839161)
#define XX_P4 UINT64_C(9650029242287828579)
#define XX_P5 UINT64_C(2870177450012600261)
static uint64_t rotate_left(uint64_t value, unsigned bits)
{
    return (value << bits) | (value >> (64 - bits));
}
static uint64_t xx_round(uint64_t accumulator, uint64_t lane)
{
    return rotate_left(accumulator + lane * XX_P2, 31) * XX_P1;
}
static uint64_t xxhash64(const uint8_t *p, size_t bytes)
{
    const uint8_t *end = p + bytes;
    uint64_t hash = XX_P5;
    if (bytes >= 32) {
        uint64_t lanes[4] = {XX_P1 + XX_P2, XX_P2, 0, 0 - XX_P1};
        do {
            for (unsigned i = 0; i < 4; ++i, p += 8)
                lanes[i] = xx_round(lanes[i], infiltratr_load_le64(p));
        } while (end - p >= 32);
        hash = rotate_left(lanes[0], 1) + rotate_left(lanes[1], 7) +
               rotate_left(lanes[2], 12) + rotate_left(lanes[3], 18);
        for (unsigned i = 0; i < 4; ++i)
            hash = (hash ^ xx_round(0, lanes[i])) * XX_P1 + XX_P4;
    }
    hash += bytes;
    while (end - p >= 8) {
        hash ^= xx_round(0, infiltratr_load_le64(p));
        hash = rotate_left(hash, 27) * XX_P1 + XX_P4;
        p += 8;
    }
    if (end - p >= 4) {
        hash ^= infiltratr_load_le32(p) * XX_P1;
        hash = rotate_left(hash, 23) * XX_P2 + XX_P3;
        p += 4;
    }
    while (p != end) {
        hash ^= *p++ * XX_P5;
        hash = rotate_left(hash, 11) * XX_P1;
    }
    hash = (hash ^ (hash >> 33)) * XX_P2;
    hash = (hash ^ (hash >> 29)) * XX_P3;
    return hash ^ (hash >> 32);
}

unsigned btrfs_digest_size(unsigned type)
{
    return type == 0 ? 4u : type == 1 ? 8u : type <= 3 ? 32u : 0u;
}

static void btrfs_digest(unsigned type, const uint8_t *data, size_t bytes, uint8_t *out)
{
    if (type == 3)
        btrfs_blake2b256(data, bytes, out);
    else if (type == 2)
        btrfs_sha256(data, bytes, out);
    else if (type == 1)
        infiltratr_store_le64(out, xxhash64(data, bytes));
    else
        infiltratr_store_le32(out, btrfs_crc32c(data, bytes));
}

bool btrfs_digest_matches(unsigned type, const uint8_t *expected,
                          const uint8_t *data, size_t bytes)
{
    uint8_t computed[32];
    unsigned width = btrfs_digest_size(type);
    if (!width)
        return false;
    btrfs_digest(type, data, bytes, computed);
    return !memcmp(computed, expected, width);
}

void btrfs_block_digest(unsigned type, uint8_t *block, size_t bytes)
{
    memset(block, 0, 32);
    btrfs_digest(type, block + 32, bytes - 32, block);
}

void btrfs_seal_super(unsigned type, uint8_t *block)
{
    btrfs_block_digest(type,block,4096);
}
