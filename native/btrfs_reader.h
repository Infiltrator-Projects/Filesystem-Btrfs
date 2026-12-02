/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef IFS_BTRFS_READER_H
#define IFS_BTRFS_READER_H
#include <infiltratr/filesystem_module_v2.h>
#include <stdbool.h>

typedef struct BtrfsReader BtrfsReader;
typedef struct BtrfsPlan BtrfsPlan;
int btrfs_reader_plan(BtrfsReader *,const char *,uint32_t,BtrfsPlan **);
int btrfs_reader_execute(BtrfsReader *,BtrfsPlan *,uint64_t *);
int btrfs_reader_verify_plan(BtrfsReader *,const BtrfsPlan *);
uint32_t btrfs_crc32c(const uint8_t *data, size_t bytes);
bool btrfs_checksum_valid(const uint8_t *block, size_t length);
uint32_t btrfs_name_hash(const uint8_t *name, size_t length);
unsigned btrfs_digest_size(unsigned type);
bool btrfs_digest_matches(unsigned type, const uint8_t *expected,
                          const uint8_t *data, size_t bytes);
void btrfs_digest(unsigned type,const uint8_t *data,size_t bytes,uint8_t *out);
void btrfs_block_digest(unsigned type,uint8_t *block,size_t bytes);
bool btrfs_reader_stale(const BtrfsReader *);
bool btrfs_reader_same_device(const BtrfsReader *,const BtrfsReader *);
int btrfs_reader_set_metadata(BtrfsReader *,const char *,const IfsFsMetadataV2 *);
int btrfs_reader_change_data(BtrfsReader *,const char *,uint64_t,const void *,uint32_t,bool);
int btrfs_reader_revert_snapshot(BtrfsReader *,uint64_t,uint32_t);
int btrfs_reader_delete_snapshot(BtrfsReader *,uint64_t);
int btrfs_reader_create_snapshot(BtrfsReader *,const char *,uint64_t *);
int btrfs_reader_set_xattr(BtrfsReader *,const char *,const char *,const void *,uint32_t,uint32_t);
int btrfs_reader_hardlink(BtrfsReader *,const char *,const char *);
int btrfs_reader_rename(BtrfsReader *,const char *,const char *);
int btrfs_reader_remove(BtrfsReader *,const char *);
int btrfs_reader_create(BtrfsReader *,const char *,uint32_t,const char *);
void btrfs_seal_super(unsigned type, uint8_t *block);
int btrfs_reader_resize(BtrfsReader *,uint64_t,uint32_t);
int btrfs_reader_trim(BtrfsReader *,uint64_t,uint64_t);
int btrfs_reader_allocation(BtrfsReader *,uint64_t,IfsFsAllocationRangeV2 *,uint32_t,uint32_t *);
int btrfs_reader_open(const IfsFsHostRuntimeV2 *host, BtrfsReader **out);
void btrfs_reader_close(BtrfsReader *reader);
int btrfs_reader_info(const BtrfsReader *,IfsFsVolumeInfoV2 *);
int btrfs_reader_label(const BtrfsReader *,char *,uint32_t,uint32_t *);
int btrfs_reader_set_label(BtrfsReader *,const char *);
int btrfs_reader_sync(BtrfsReader *);
int btrfs_reader_check_superblocks(BtrfsReader *,uint64_t *);
int btrfs_reader_scrub(BtrfsReader *,uint64_t *);
int btrfs_reader_repair(BtrfsReader *,uint64_t *);
int btrfs_reader_snapshot(BtrfsReader *,uint32_t,IfsFsSnapshotV2 *);
int btrfs_reader_metadata(BtrfsReader *r,const char *path,IfsFsMetadataV2 *out);
int btrfs_reader_get_xattr(BtrfsReader *,const char *,const char *,void *,uint32_t,uint32_t *);
int btrfs_reader_get_acl(BtrfsReader *,const char *,void *,uint32_t,uint32_t *);
int btrfs_reader_open_path(BtrfsReader *,const char *,bool,bool,char **,uint64_t *);
int btrfs_reader_create_path(BtrfsReader *,const char *,char **);
int btrfs_reader_readlink(BtrfsReader *,const char *,char *,uint32_t,uint32_t *);
int btrfs_reader_stat(BtrfsReader *reader, const char *path, IfsFsEntryV2 *out);
int btrfs_reader_stat_nofollow(BtrfsReader *reader,const char *path,IfsFsEntryV2 *out);
int btrfs_reader_list(BtrfsReader *reader, const char *path, uint32_t index, IfsFsEntryV2 *out);
int btrfs_reader_read(BtrfsReader *reader, const char *path, uint64_t offset, void *out,
                      uint32_t bytes);
int btrfs_reader_map(BtrfsReader *,const char *,uint64_t,
                     IfsFsExtentV2 *,uint32_t,uint32_t *);
#endif
