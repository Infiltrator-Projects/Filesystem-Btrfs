/* SPDX-License-Identifier: GPL-3.0-or-later
 * Btrfs type 3 uses unkeyed BLAKE2b with a 32-byte digest.
 */
#ifndef BTRFS_BLAKE2_H
#define BTRFS_BLAKE2_H
static const uint64_t blake_iv[8] = {
    UINT64_C(0x6a09e667f3bcc908), UINT64_C(0xbb67ae8584caa73b),
    UINT64_C(0x3c6ef372fe94f82b), UINT64_C(0xa54ff53a5f1d36f1),
    UINT64_C(0x510e527fade682d1), UINT64_C(0x9b05688c2b3e6c1f),
    UINT64_C(0x1f83d9abfb41bd6b), UINT64_C(0x5be0cd19137e2179)
};
static uint64_t blake_rotate(uint64_t x, unsigned bits)
{
    return (x >> bits) | (x << (64 - bits));
}
static void blake_mix(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d,
                      uint64_t x, uint64_t y)
{
    *a += *b + x;
    *d = blake_rotate(*d ^ *a, 32);
    *c += *d;
    *b = blake_rotate(*b ^ *c, 24);
    *a += *b + y;
    *d = blake_rotate(*d ^ *a, 16);
    *c += *d;
    *b = blake_rotate(*b ^ *c, 63);
}
static void blake_block(uint64_t h[8], const uint8_t *data, uint64_t consumed, bool last)
{
    static const uint8_t perm[10][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
        {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
        {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
        {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
        {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},
        {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},
        {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
        {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
        {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}
    };
    uint64_t v[16], m[16];
    memcpy(v, h, sizeof(blake_iv));
    memcpy(v+8, blake_iv, sizeof(blake_iv));
    v[12] ^= consumed;
    if (last)
        v[14] = ~v[14];
    for (unsigned i=0; i<16; ++i)
        m[i] = infiltratr_load_le64(data + 8*i);
    for (unsigned round=0; round<12; ++round) {
        const uint8_t *s = perm[round % 10];
        for (unsigned i=0; i<4; ++i)
            blake_mix(&v[i], &v[4+i], &v[8+i], &v[12+i], m[s[2*i]], m[s[2*i+1]]);
        for (unsigned i=0; i<4; ++i)
            blake_mix(&v[i], &v[4+(i+1)%4], &v[8+(i+2)%4], &v[12+(i+3)%4],
                      m[s[8+2*i]], m[s[9+2*i]]);
    }
    for (unsigned i=0; i<8; ++i)
        h[i] ^= v[i] ^ v[i+8];
}
static void btrfs_blake2b256(const uint8_t *data, size_t bytes, uint8_t *out)
{
    uint64_t state[8], consumed = 0;
    memcpy(state, blake_iv, sizeof(state));
    state[0] ^= UINT64_C(0x01010020); /* fanout=1, depth=1, digest=32 */
    while (bytes > 128) {
        consumed += 128;
        blake_block(state, data, consumed, false);
        data += 128;
        bytes -= 128;
    }
    uint8_t final[128] = {0};
    memcpy(final, data, bytes);
    blake_block(state, final, consumed + bytes, true);
    for (unsigned i=0; i<4; ++i)
        infiltratr_store_le64(out + 8*i, state[i]);
}
#endif
