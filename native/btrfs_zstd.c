/* SPDX-License-Identifier: GPL-3.0-or-later
 * Compile only the upstream Zstandard decoder. Btrfs frames never need a
 * dictionary and the caller supplies all workspace via the Common V2 host.
 */
#include <stddef.h>
#define ZSTD_DEPS_MALLOC
#define ZSTD_malloc(size) ((void)(size), (void *)0)
#define ZSTD_calloc(n,size) ((void)(n), (void)(size), (void *)0)
#define ZSTD_free(ptr) ((void)(ptr))
#define DYNAMIC_BMI2 0
#define ZSTD_NO_INTRINSICS
#include "zstddeclib-in.c"
