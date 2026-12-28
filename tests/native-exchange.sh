#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercise the unmodified freestanding module on disposable regular files.
# The Linux mount helper accepts no external drives and detaches its loop.
set -euo pipefail
export LC_ALL=C
root=$PWD
common=$root/.common-v2/include
out=$(mktemp -d)
cleanup() {
    if ! mountpoint -q "$out/media/mnt"; then rm -rf "$out"; fi
}
trap cleanup EXIT
mkdir "$out/btrfs"
cp build/BTRFS.so "$out/btrfs/"
(
    cd .boot
    cc -std=c11 -O2 -Wall -Wextra -Werror -I"$common" tests/released_media.c -o "$out/create" -ldl
    cc -std=c11 -O2 -Wall -Wextra -Werror -fno-tree-loop-distribute-patterns -I"$common" \
        tests/common_v2_media_test.c src/core/common_v2_{elf,module,memory}.c -o "$out/check"
)
# Report the rejected transaction path on a *second* copy of the seed.
# A diagnostic retry can never qualify the original binary or the volume.
trace_failure(){
    local seed=$1
    [[ -f $seed ]] || return 1
    btrfs inspect-internal dump-super "$seed" | head -100
    btrfs inspect-internal dump-tree -t root "$seed" | grep -E 'ROOT_ITEM|bytenr|level ' | head -80
    cat > "$out/trace.h" <<'EOF'
#include <stdio.h>
#include <infiltratr/filesystem_module_v2.h>
static inline int report_unsupported(const char *file, const char *func, unsigned line) {
    fprintf(stderr, "Btrfs unsupported at %s:%u %s\n", file, line, func);
    return IFS_FS_UNSUPPORTED;
}
#undef IFS_FS_UNSUPPORTED
#define IFS_FS_UNSUPPORTED report_unsupported(__FILE__,__func__,__LINE__)
EOF
    cc -shared -fPIC -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -O0 -I native \
        -Ibuild/_deps/infiltratr_common-src/include -include "$out/trace.h" \
        native/btrfs_{reader,compress,zstd,checksum}.c module/btrfs_v2_probe.c \
        -o "$out/debug.so" || return 1
    "$out/create" --exchange "$seed" "$out/debug.so" btrfs 512 "$out/trace.img" \
        /PROOF.BIN "$out/media/driver.bin" /NEW.BIN "$out/media/created.bin"
}
for origin in provider native; do
    bash .boot/tests/native/prepare.sh "$out" btrfs
    if ! bash .boot/tests/native/linux.sh "$out" btrfs "$origin"; then
        trace_failure "$out/media/$origin.img" || true
        exit 1
    fi
    rm -rf "$out/media"
done
