/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IFS_BTRFS_CODEC_H
#define IFS_BTRFS_CODEC_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

enum { BT_LL, BT_OF, BT_ML, BT_UNIT = 128 * 1024 };
/* Tables in sequence-stream order. Each cell describes the current
 * symbol and a contiguous interval of possible successor states. */
typedef struct {
    uint16_t first;
    uint8_t symbol, bits;
} BtCell;
typedef struct {
    unsigned log;
    bool valid;
    BtCell row[512];
} BtTable;
void bt_default_table(BtTable *table, unsigned kind);
unsigned bt_length_base(unsigned kind, unsigned code, unsigned *bits);
size_t bt_zstd_space(void);
bool bt_zstd_decode(const uint8_t *src, size_t size, uint8_t *out, size_t wanted,
                    unsigned padding_limit, void *workspace);
size_t bt_encoder_space(unsigned codec);
size_t bt_encode(unsigned codec, const uint8_t *plain, unsigned bytes,
                 unsigned sector, uint8_t *out, void *workspace);
#endif
