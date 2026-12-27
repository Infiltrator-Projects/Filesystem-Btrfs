/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IFS_BTRFS_ENCODE_H
#define IFS_BTRFS_ENCODE_H
#include "btrfs_codec.h"

/* Reserve a compressed extent only if it saves at least one sector. */
static int btrfs_encode_extent(BtrfsReader *r, unsigned codec, const uint8_t *plain,
                               uint32_t bytes, uint8_t *out, uint32_t *stored)
{
    *stored = 0;
    if (!bytes || bytes > BT_UNIT || !r->sector || bytes % r->sector || !codec || codec > 3)
        return IFS_FS_INVALID;
    if (bytes <= r->sector) return IFS_FS_OK;
    void *workspace = allocate(r, bt_encoder_space(codec));
    if (!workspace) return IFS_FS_NO_MEMORY;
    uint32_t n = (uint32_t)bt_encode(codec, plain, bytes, r->sector, out, workspace);
    release(r, workspace);
    uint32_t rounded = (n + r->sector - 1u) & ~(r->sector - 1u);
    if (!n || rounded >= bytes) return IFS_FS_OK;
    memset(out + n, 0, rounded - n);
    *stored = rounded;
    return IFS_FS_OK;
}
#endif
