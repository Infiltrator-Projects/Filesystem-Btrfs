#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
for sector in 512 4096; do
    "$1" "$2" "$work/$sector.img" 1 "$sector"
    # The provider performs the format and all mutations. The independent
    # canonical checker must agree with the resulting on-disk structures.
    checker=${3:-btrfs}
    "$checker" check --readonly "$work/$sector.img"
    # Read the actual provider-written compressed allocations with the
    # independent btrfs-progs reader, not merely with our own decoder.
    mkdir "$work/restore-$sector"
    "$checker" restore "$work/$sector.img" "$work/restore-$sector"
    head -c 65536 /dev/zero | tr '\000' Q > "$work/expected-$sector"
    printf '\253\315\357\022\064' | dd of="$work/expected-$sector" bs=1 seek=8197 conv=notrunc status=none
    for codec in zlib lzo zstd; do
        cmp "$work/expected-$sector" "$work/restore-$sector/compressed/$codec"
    done
done
