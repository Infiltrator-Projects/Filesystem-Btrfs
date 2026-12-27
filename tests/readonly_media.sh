#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Read through the same standalone ELF that Boot receives.
set -euo pipefail
check=$(realpath "${1:?V2 test executable}")
module=$(realpath "${2:?BTRFS.so}")
validation=$(realpath "$(dirname "$0")/check-single-driver.sh")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p source/boot source/many
if [[ -n ${BTRFS_TEST_KERNEL:-} ]]; then
    cp -- "$BTRFS_TEST_KERNEL" source/boot/vmlinuz
else
    dd if=/dev/urandom of=source/boot/vmlinuz bs=1M count=2 status=none
fi
if [[ -n ${BTRFS_TEST_INITRAMFS:-} ]]; then
    cp -- "$BTRFS_TEST_INITRAMFS" source/boot/initramfs
else
    dd if=/dev/urandom of=source/boot/initramfs bs=128K count=1 status=none
fi
printf 'inline Btrfs data\n' > source/boot/inline
truncate -s 262144 source/boot/sparse
printf 'written tail' | dd of=source/boot/sparse bs=1 seek=210000 conv=notrunc status=none
# Force an internal FS-tree node and verify bounds on more than one leaf.
for ((i=0;i<512;i++)); do printf '%d\n' "$i" > "source/many/file-$i"; done
truncate -s 192M clean.img
mkfs.btrfs -q -f -s 4096 -n 16384 -m dup -d single --csum crc32c --rootdir source clean.img
btrfs check --readonly clean.img >/dev/null
bash "$validation" "$module"
cp --sparse=always --reflink=auto clean.img bad-tree.img
cp --sparse=always --reflink=auto clean.img single-bad-tree.img
cp --sparse=always --reflink=auto clean.img bad-data.img
# Locate the current tree by its on-disk FSID and logical address, including
# both DUP replicas. Locate file data independently using whole-sector bytes.
python3 - <<'PY'
import mmap
from pathlib import Path
with open('bad-tree.img','r+b') as f, mmap.mmap(f.fileno(),0) as disk:
    sb = disk[65536:65536+4096]
    needle = sb[32:48] + sb[80:88]
    hits = 0
    i = disk.find(needle)
    while i != -1:
        if i % 4096 == 32:
            disk[i-32] ^= 1
            hits += 1
        i = disk.find(needle,i+len(needle))
    assert hits == 2, hits
with open('single-bad-tree.img','r+b') as f, mmap.mmap(f.fileno(),0) as disk:
    sb = disk[65536:65536+4096]
    needle = sb[32:48] + sb[80:88]
    i = disk.find(needle)
    assert i >= 32 and i % 4096 == 32
    disk[i-32] ^= 1  # Damage one DUP metadata copy, leave its mirror intact.
with open('bad-data.img','r+b') as f, mmap.mmap(f.fileno(),0) as disk:
    with open('source/boot/vmlinuz','rb') as kernel:
        needle = kernel.read(4096)
    assert len(needle) == 4096
    i = disk.find(needle)
    assert i >= 0 and i % 4096 == 0 and disk.find(needle,i+1) == -1
    disk[i+4079] ^= 1  # A one-byte read at offset zero must catch this.
PY
sha256sum clean.img bad-tree.img single-bad-tree.img bad-data.img > images.sha256
"$check" "$module" clean.img source 512 clean
"$check" "$module" clean.img source 4096 clean
"$check" "$module" bad-tree.img source 4096 bad-tree
"$check" "$module" single-bad-tree.img source 4096 single-bad-tree
"$check" "$module" bad-data.img source 512 bad-data
sha256sum -c images.sha256

# Older mkfs.btrfs has no rootdir compression option. On newer releases,
# cover both full compression units and an unaligned final sector.
help=$(mkfs.btrfs --help 2>&1 || true)
if [[ "$help" == *--compress* ]]; then
    mkdir -p tail/boot
    python3 - <<'ENDDATA'
from pathlib import Path
Path("tail/boot/vmlinuz").write_bytes(bytes(range(251)) * 731)
ENDDATA
    for codec in zlib lzo zstd; do
        truncate -s 192M tail.img
        mkfs.btrfs -q -f -s 4096 -n 16384 -m dup -d single --csum crc32c \
            --rootdir tail --compress "$codec" tail.img
        btrfs inspect-internal dump-tree -t fs tail.img > tail.tree
        grep -F "($codec)" tail.tree
        sha256sum tail.img > tail.sha256
        for sector in 512 4096; do
            "$check" "$module" tail.img tail "$sector" compressed-tail
        done
        sha256sum -c tail.sha256
    done
fi
