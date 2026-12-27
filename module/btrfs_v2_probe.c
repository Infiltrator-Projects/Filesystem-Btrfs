/* SPDX-License-Identifier: GPL-3.0-or-later
 * Common V2 Btrfs probe, using the source-owned CRC32C validator. All
 * device reads are bounded host callbacks, not path or fd operations.
 * Legacy native analysis and recovery remain available during migration.
 */
#include <infiltratr/filesystem_module_v2.h>
#include <infiltratr/filesystem_ro_sessions_v2.h>
/* Strict Common V2 identity is retained even with native LTO and GC. */
__attribute__((used, retain, section(".ifsmeta"))) static const char ifs_btrfs_v2_identity[] =
    "IFS-MODULE:btrfs:common2";

#include "btrfs_reader.h"
#include "btrfs_leaf.h"
#include <limits.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifndef IFS_BTRFS_FIRMWARE
static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t le64(const uint8_t *p) { return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32); }
#endif
static int inspect(const IfsFsHostRuntimeV2 *h, uint32_t *variant, IfsFsVolumeInfoV2 *volume)
{
    if(!variant || !ifs_fs_host_v2_valid(h))return IFS_FS_INVALID;
    *variant=0u;
    BtrfsReader *reader=NULL;int rc=btrfs_reader_open(h,&reader);
    if(rc!=IFS_FS_OK)return rc;
    if(volume){volume->structure_bytes=sizeof(*volume);rc=btrfs_reader_info(reader,volume);}
    if(rc==IFS_FS_OK)*variant=1u;
    btrfs_reader_close(reader);return rc;
}
static int probe(const IfsFsHostRuntimeV2 *h, uint32_t *variant)
{
    return inspect(h, variant, NULL);
}

/* Each handle retains its immutable reader until the last in-flight operation
 * completes. A concurrent close returns BUSY rather than freeing live I/O. */
typedef struct {
    uintptr_t token;
    unsigned active,mutation;
    BtrfsReader *reader;
    IfsFsHostRuntimeV2 host;
    struct OpenHandle *handles;
#ifndef IFS_BTRFS_FIRMWARE
    BtrfsPlan *plan;
    uintptr_t plan_token;
    bool plan_busy,plan_retired;
#endif
} Mount;
typedef struct OpenHandle {
    uintptr_t token;
    unsigned active;
    uint32_t flags,index,directory;
    uint64_t size;
    char *path;
    struct OpenHandle *next;
} OpenHandle;
static Mount mounts[IFS_FS_RO_MAX_SESSIONS_V2];
static atomic_flag registry_lock = ATOMIC_FLAG_INIT;
static uintptr_t next_token;
static uintptr_t next_handle_token;
static void lock_mounts(void)
{
    while (atomic_flag_test_and_set_explicit(&registry_lock, memory_order_acquire)) {
    }
}
static void unlock_mounts(void)
{
    atomic_flag_clear_explicit(&registry_lock, memory_order_release);
}
static Mount *find_mount(void *handle)
{
    for (unsigned i = 0; i < IFS_FS_RO_MAX_SESSIONS_V2; ++i)
        if (handle && mounts[i].token == (uintptr_t)handle)
            return &mounts[i];
    return NULL;
}
static int mount_volume_impl(const IfsFsHostRuntimeV2 *h, void **handle, IfsFsVolumeInfoV2 *info)
{
    if (!handle || !info || info->structure_bytes < sizeof(*info))
        return IFS_FS_INVALID;
    *handle = NULL;
    if (!ifs_fs_host_v2_valid(h))
        return IFS_FS_INVALID;
    /* Read operations are also safe on a writable device when its owner has
     * granted this provider exclusive access for the mounted generation. */
    if (!(h->capabilities & IFS_FS_HOST_READ_ONLY) &&
        !(h->capabilities & IFS_FS_HOST_EXCLUSIVE))
        return IFS_FS_ACCESS;
    BtrfsReader *reader=NULL;
    int rc=btrfs_reader_open(h,&reader);
    if(rc!=IFS_FS_OK)return rc;
    IfsFsVolumeInfoV2 measured={.structure_bytes=sizeof(measured)};
    rc=btrfs_reader_info(reader,&measured);
    if(rc!=IFS_FS_OK){btrfs_reader_close(reader);return rc;}
    lock_mounts();
    for(unsigned i=0;i<IFS_FS_RO_MAX_SESSIONS_V2;++i) {
        Mount *other=&mounts[i];
        if(other->reader && (!(h->capabilities & IFS_FS_HOST_READ_ONLY) ||
           !(other->host.capabilities & IFS_FS_HOST_READ_ONLY)) &&
           btrfs_reader_same_device(reader,other->reader)) {
            unlock_mounts();btrfs_reader_close(reader);return IFS_FS_BUSY;
        }
    }
    for (unsigned i = 0; i < IFS_FS_RO_MAX_SESSIONS_V2 && next_token != UINTPTR_MAX; ++i) {
        if (mounts[i].reader)
            continue;
        /* Keep the monotonically issued token private to this module.
         * A token from another filesystem should not normally identify
         * the same session index in this independent provider. */
        uintptr_t token=++next_token ^ (uintptr_t)(void *)mounts;
        if (!token) {
            if (next_token==UINTPTR_MAX) break;
            token=++next_token ^ (uintptr_t)(void *)mounts;
        }
        mounts[i] = (Mount){.token=token,.reader=reader};
        size_t supplied=h->structure_bytes<sizeof(mounts[i].host)?
            h->structure_bytes:sizeof(mounts[i].host);
        memcpy(&mounts[i].host,h,supplied);
        mounts[i].host.structure_bytes=(uint32_t)supplied;
        *handle = (void *)mounts[i].token;
        *info = measured;
        break;
    }
    unlock_mounts();
    if (*handle)
        return IFS_FS_OK;
    btrfs_reader_close(reader);
    return IFS_FS_BUSY;
}
static int unmount_volume(void *handle)
{
    lock_mounts();
    Mount *m = find_mount(handle);
    if (!m || m->active || m->handles) {
        int rc = m ? IFS_FS_BUSY : IFS_FS_INVALID;
        unlock_mounts();
        return rc;
    }
    BtrfsReader *reader = m->reader;
#ifndef IFS_BTRFS_FIRMWARE
    BtrfsPlan *plan=m->plan;
    IfsFsHostRuntimeV2 host=m->host;
#endif
    *m = (Mount){0};
    unlock_mounts();
#ifndef IFS_BTRFS_FIRMWARE
    if(plan)host.release(host.context,plan);
#endif
    btrfs_reader_close(reader);
    return IFS_FS_OK;
}
static Mount *acquire(void *handle)
{
    lock_mounts();
    Mount *m = find_mount(handle);
    if (m && !m->mutation && !btrfs_reader_stale(m->reader) && m->active != UINT_MAX)
        ++m->active;
    else
        m = NULL;
    unlock_mounts();
    return m;
}
static Mount *begin_mutation(void *handle,int *status)
{
    lock_mounts();Mount *m=find_mount(handle);
    if(!m){*status=IFS_FS_INVALID;}
    else if(m->active || m->mutation || btrfs_reader_stale(m->reader)){*status=IFS_FS_BUSY;m=NULL;}
    else {m->mutation=1u;m->active=1u;*status=IFS_FS_OK;}
    unlock_mounts();return m;
}
static int finish_mutation(Mount *m,int rc)
{
    lock_mounts();m->active=0u;m->mutation=0u;unlock_mounts();return rc;
}
static int finished(Mount *m, int rc)
{
    lock_mounts();
    --m->active;
    unlock_mounts();
    return rc;
}
static int query_volume(void *handle,IfsFsVolumeInfoV2 *info)
{
    Mount *m=acquire(handle);
    return m ? finished(m,btrfs_reader_info(m->reader,info)) : IFS_FS_INVALID;
}
static int stat_file(void *handle, const char *path, IfsFsEntryV2 *entry)
{
    Mount *m = acquire(handle);
    return m ? finished(m, btrfs_reader_stat(m->reader, path, entry)) : IFS_FS_INVALID;
}
static int list_directory(void *handle, const char *path, uint32_t index, IfsFsEntryV2 *entry)
{
    Mount *m = acquire(handle);
    return m ? finished(m, btrfs_reader_list(m->reader, path, index, entry)) : IFS_FS_INVALID;
}
static int read_file(void *handle, const char *path, uint64_t offset, void *out, uint32_t bytes)
{
    Mount *m = acquire(handle);
    return m ? finished(m, btrfs_reader_read(m->reader, path, offset, out, bytes)) : IFS_FS_INVALID;
}

/* Canonical handles retain a path within the mounted generation. Mutations
 * fence concurrent handles while publishing the replacement roots, so a
 * re-resolved path cannot observe a partly published transaction. Per-handle
 * serialization keeps directory cursors exact and makes close race-free. */
static OpenHandle *find_open(Mount *m,void *token,uint32_t directory)
{
    for(OpenHandle *state=m->handles;state;state=state->next)
        if(state->token==(uintptr_t)token && state->directory==directory)return state;
    return NULL;
}
static OpenHandle *acquire_open(void *volume,void *token,uint32_t directory,Mount **owner)
{
    lock_mounts();
    Mount *m=find_mount(volume);OpenHandle *state=m?find_open(m,token,directory):NULL;
    if(!state || state->active || m->mutation || btrfs_reader_stale(m->reader) || m->active==UINT_MAX)state=NULL;
    else {state->active=1u;++m->active;}
    unlock_mounts();*owner=state?m:NULL;return state;
}
static int finish_open(Mount *m,OpenHandle *state,int rc)
{
    lock_mounts();state->active=0u;--m->active;unlock_mounts();return rc;
}
static int allocate_open(Mount *m,const char *path,uint32_t flags,uint32_t directory,
                         uint64_t size,void **out)
{
    size_t length=strlen(path);
    if(length==SIZE_MAX)return IFS_FS_NO_SPACE;
    OpenHandle *state=m->host.allocate(m->host.context,sizeof(*state));
    char *copy=state?m->host.allocate(m->host.context,length+1u):NULL;
    if(!state || !copy) {
        if(copy)m->host.release(m->host.context,copy);
        if(state)m->host.release(m->host.context,state);
        return IFS_FS_NO_MEMORY;
    }
    memcpy(copy,path,length+1u);memset(state,0,sizeof(*state));
    state->path=copy;state->flags=flags;state->directory=directory;state->size=size;
    lock_mounts();
    if(next_handle_token==UINTPTR_MAX || !find_mount((void *)m->token)) {
        unlock_mounts();m->host.release(m->host.context,copy);
        m->host.release(m->host.context,state);return IFS_FS_BUSY;
    }
    state->token=++next_handle_token^(uintptr_t)(void *)mounts;
    if(!state->token && next_handle_token!=UINTPTR_MAX)
        state->token=++next_handle_token^(uintptr_t)(void *)mounts;
    if(!state->token) {
        unlock_mounts();m->host.release(m->host.context,copy);
        m->host.release(m->host.context,state);return IFS_FS_BUSY;
    }
    state->next=m->handles;m->handles=state;*out=(void *)state->token;
    unlock_mounts();return IFS_FS_OK;
}
#ifndef IFS_BTRFS_FIRMWARE
static int open_mutating(void *,const char *,uint32_t,void **);
#endif
static int open_file(void *volume,const char *path,uint32_t flags,void **out)
{
    if(!out || !ifs_fs_open_flags_valid(flags))return IFS_FS_INVALID;
    *out=NULL;
    uint32_t allowed=IFS_FS_OPEN_READ|IFS_FS_OPEN_NOFOLLOW;
#ifndef IFS_BTRFS_FIRMWARE
    if(flags&(IFS_FS_OPEN_CREATE|IFS_FS_OPEN_TRUNCATE))
        return open_mutating(volume,path,flags,out);
    allowed|=IFS_FS_OPEN_WRITE;
#endif
    if(flags&~allowed)return IFS_FS_UNSUPPORTED;
    Mount *m=acquire(volume);if(!m)return IFS_FS_INVALID;
    if((flags&IFS_FS_OPEN_WRITE) && ((m->host.capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(m->host.capabilities&IFS_FS_HOST_EXCLUSIVE) || !(m->host.capabilities&IFS_FS_HOST_DURABLE)))
        return finished(m,IFS_FS_ACCESS);
    char *target=NULL; uint64_t size;
    int rc=btrfs_reader_open_path(m->reader,path,(flags & IFS_FS_OPEN_NOFOLLOW)!=0,
                                  false,&target,&size);
    if(rc==IFS_FS_OK) {
        rc=allocate_open(m,target,flags,0u,size,out);
        m->host.release(m->host.context,target);
    }
    return finished(m,rc);
}
static int open_directory(void *volume,const char *path,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    Mount *m=acquire(volume);if(!m)return IFS_FS_INVALID;
    char *target=NULL; uint64_t size;
    int rc=btrfs_reader_open_path(m->reader,path,false,true,&target,&size);
    if(rc==IFS_FS_OK) {
        rc=allocate_open(m,target,IFS_FS_OPEN_READ,1u,size,out);
        m->host.release(m->host.context,target);
    }
    return finished(m,rc);
}
static int close_open(void *volume,void *token,uint32_t directory)
{
    lock_mounts();Mount *m=find_mount(volume);OpenHandle **link=m?&m->handles:NULL;
    while(link && *link && ((*link)->token!=(uintptr_t)token ||
          (*link)->directory!=directory))link=&(*link)->next;
    if(!link || !*link || (*link)->active) {
        int rc=link&&*link?IFS_FS_BUSY:IFS_FS_INVALID;unlock_mounts();return rc;
    }
    OpenHandle *state=*link;IfsFsHostRuntimeV2 host=m->host;
    *link=state->next;unlock_mounts();
    host.release(host.context,state->path);
    host.release(host.context,state);return IFS_FS_OK;
}
static int close_file(void *volume,void *file){return close_open(volume,file,0u);}
static int close_directory(void *volume,void *cursor){return close_open(volume,cursor,1u);}
static int pread_file(void *volume,void *file,uint64_t offset,void *destination,
                      uint32_t capacity,uint32_t *read_bytes)
{
    if(!read_bytes || (!destination && capacity))return IFS_FS_INVALID;
    *read_bytes=0u;
    Mount *m;OpenHandle *state=acquire_open(volume,file,0u,&m);
    if(!state)return IFS_FS_INVALID;
    if(!(state->flags&IFS_FS_OPEN_READ))return finish_open(m,state,IFS_FS_ACCESS);
    char name[256];IfsFsEntryV2 entry={.structure_bytes=sizeof(entry),.name=name,.name_capacity=sizeof(name)};
    int rc=btrfs_reader_stat(m->reader,state->path,&entry);
    if(rc!=IFS_FS_OK)return finish_open(m,state,rc);
    uint64_t available=offset<entry.size_bytes?entry.size_bytes-offset:0;
    uint32_t take=available<capacity?(uint32_t)available:capacity;
    rc=take?btrfs_reader_read(m->reader,state->path,offset,destination,take):IFS_FS_OK;
    if(rc==IFS_FS_OK)*read_bytes=take;
    return finish_open(m,state,rc);
}
static int next_directory(void *volume,void *cursor,IfsFsEntryV2 *entry)
{
    Mount *m;OpenHandle *state=acquire_open(volume,cursor,1u,&m);
    if(!state)return IFS_FS_INVALID;
    int rc=btrfs_reader_list(m->reader,state->path,state->index,entry);
    if(rc==IFS_FS_OK)++state->index;
    return finish_open(m,state,rc);
}
static int sync_open_file(void *volume,void *file,uint32_t flags)
{
    if(flags&~IFS_FS_SYNC_ALL)return IFS_FS_INVALID;
    Mount *m;OpenHandle *state=acquire_open(volume,file,0u,&m);
    if(!state)return IFS_FS_INVALID;
    int rc=IFS_FS_OK;
    if(!(m->host.capabilities&IFS_FS_HOST_READ_ONLY)) {
        if(!m->host.flush || !(m->host.capabilities&IFS_FS_HOST_DURABLE))rc=IFS_FS_ACCESS;
        else if(m->host.flush(m->host.context))rc=IFS_FS_IO_ERROR;
    }
    return finish_open(m,state,rc);
}
#ifndef IFS_BTRFS_FIRMWARE
static int pwrite_file(void *,void *,uint64_t,const void *,uint32_t,uint32_t *);
static int resize_file(void *,void *,uint64_t);
#endif
static const IfsFsHandlesV2 handle_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(handle_ops),IFS_FS_GROUP_HANDLES,0u,
             IFS_FS_HANDLE_OPEN|IFS_FS_HANDLE_READ|IFS_FS_HANDLE_DIR|IFS_FS_HANDLE_SYNC
#ifndef IFS_BTRFS_FIRMWARE
             |IFS_FS_HANDLE_WRITE|IFS_FS_HANDLE_RESIZE
#endif
    },
    .sync=sync_open_file,
#ifndef IFS_BTRFS_FIRMWARE
    .pwrite=pwrite_file,.resize=resize_file,
#endif
    .open=open_file,.close=close_file,.pread=pread_file,
    .open_dir=open_directory,.next_dir=next_directory,.close_dir=close_directory
};
/* Pin the mounted reader for metadata I/O just as for file reads. */
static int get_metadata(void *handle,const char *path,IfsFsMetadataV2 *out)
{
    Mount *m=acquire(handle);
    return m ? finished(m,btrfs_reader_metadata(m->reader,path,out)) : IFS_FS_INVALID;
}
static int read_link(void *handle,const char *path,char *out,uint32_t capacity,uint32_t *written)
{
    Mount *m=acquire(handle);
    return m?finished(m,btrfs_reader_readlink(m->reader,path,out,capacity,written)):
        IFS_FS_INVALID;
}
static int get_xattr(void *handle,const char *path,const char *key,void *data,
                     uint32_t capacity,uint32_t *bytes)
{
    Mount *m=acquire(handle);
    return m?finished(m,btrfs_reader_get_xattr(m->reader,path,key,data,capacity,bytes)):
        IFS_FS_INVALID;
}
static int get_acl(void *handle,const char *path,void *data,uint32_t capacity,uint32_t *bytes)
{
    Mount *m=acquire(handle);
    return m?finished(m,btrfs_reader_get_acl(m->reader,path,data,capacity,bytes)):
        IFS_FS_INVALID;
}
#ifndef IFS_BTRFS_FIRMWARE
static int set_metadata(void *,const char *,const IfsFsMetadataV2 *);
static int set_xattr(void *,const char *,const char *,const void *,uint32_t,uint32_t);
static int set_acl(void *,const char *,const void *,uint32_t);
static int create_hardlink(void *,const char *,const char *);
static int create_symlink(void *,const char *,const char *);
#endif
static const IfsFsMetadataOpsV2 metadata_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(metadata_ops),IFS_FS_GROUP_METADATA,0u,
             IFS_FS_META_GET_TIMES|IFS_FS_META_GET_MODE|IFS_FS_META_READLINK|
             IFS_FS_META_GET_XATTR|IFS_FS_META_GET_ACL
#ifndef IFS_BTRFS_FIRMWARE
             |IFS_FS_META_SYMLINK|IFS_FS_META_HARDLINK|IFS_FS_META_SET_XATTR|IFS_FS_META_SET_ACL|IFS_FS_META_SET_TIMES|IFS_FS_META_SET_MODE
#endif
    },
#ifndef IFS_BTRFS_FIRMWARE
    .set_xattr=set_xattr,.set_acl=set_acl,.symlink=create_symlink,.hardlink=create_hardlink,.set=set_metadata,
#endif
    .get=get_metadata,.readlink=read_link,.get_xattr=get_xattr,.get_acl=get_acl
};
#ifndef IFS_BTRFS_FIRMWARE
/* Single-device mixed-block-group native formatter. All addresses are
 * partition-relative, with independent physical and logical extent records.
 * Disk layout follows Btrfs's packed tree structures; the existing CRC32C
 * implementation is shared with the production reader. No external mkfs.
 * Mixed block groups require tree nodes and sectors of the same size.
 * Larger volumes get separate DATA and METADATA groups so payload bytes
 * cannot displace tree blocks. Start the data group beyond the 64 MiB
 * superblock mirror and stop before the next mirror at 256 GiB. */
enum { FMT_SECTOR=4096u,FMT_MAX_NODE=65536u,FMT_DATA=72u<<20,FMT_SYSTEM=1048576u,
       FMT_SYSTEM_LEN=4194304u,FMT_MIXED=8388608u,FMT_MIXED_LEN=33554432u };
#define FMT_RELOC (UINT64_MAX-8u)
typedef struct {
    uint32_t node;
    uint8_t raw[FMT_MAX_NODE];
} FormatLeaf;
static atomic_flag format_gate=ATOMIC_FLAG_INIT;
static void f16(uint8_t *p,uint32_t x)
{p[0]=(uint8_t)x;p[1]=(uint8_t)(x>>8);}
static void f32(uint8_t *p,uint32_t x)
{f16(p,x);f16(p+2,x>>16);}
static void f64(uint8_t *p,uint64_t x)
{f32(p,(uint32_t)x);f32(p+4,(uint32_t)(x>>32));}
static void fkey(uint8_t *p,uint64_t object,uint8_t type,uint64_t offset)
{f64(p,object);p[8]=type;f64(p+9,offset);}
static int fwrite_at(const IfsFsHostRuntimeV2 *h,uint64_t at,const void *p,uint32_t n)
{
    if(h->cancelled && h->cancelled(h->context))return IFS_FS_BUSY;
    return ifs_fs_host_write_bytes_v2(h,at,p,n);
}
static void leaf_begin(FormatLeaf *leaf,const uint8_t *ids,uint64_t address,uint64_t owner)
{
    memset(leaf->raw,0,leaf->node);
    memcpy(leaf->raw+32,ids,16u);f64(leaf->raw+48,address);
    f64(leaf->raw+56,(UINT64_C(1)<<56)|1u);
    memcpy(leaf->raw+64,ids+32,16u);
    f64(leaf->raw+80,1u);f64(leaf->raw+88,owner);
}
/* The initial trees have a fixed, explicitly sorted key sequence.
 * Insertions are bounded and checked rather than relying on fixture sizes. */
static uint8_t *leaf_item(FormatLeaf *leaf,uint64_t object,uint8_t type,
                          uint64_t offset,uint32_t bytes)
{
    uint8_t *payload=NULL;
    return btrfs_leaf_insert(leaf->raw,leaf->node,object,type,offset,bytes,&payload)==IFS_FS_OK
        ? payload : NULL;
}
static int leaf_commit(const IfsFsHostRuntimeV2 *h,FormatLeaf *leaf)
{
    f32(leaf->raw,btrfs_crc32c(leaf->raw+32,leaf->node-32u));
    return fwrite_at(h,le64(leaf->raw+48),leaf->raw,leaf->node);
}
static void chunk_record(uint8_t *p,const uint8_t *ids,uint64_t at,uint64_t length,uint64_t flags)
{
    f64(p,length);f64(p+8,2u);f64(p+16,65536u);f64(p+24,flags);
    f32(p+32,FMT_SECTOR);f32(p+36,FMT_SECTOR);f32(p+40,FMT_SECTOR);
    f16(p+44,1u);f16(p+46,1u);f64(p+48,1u);f64(p+56,at);
    memcpy(p+64,ids+16,16u);
}
static void inode_record(uint8_t *p,uint64_t size,uint64_t now,uint32_t node)
{
    f64(p,1u);f64(p+8,1u);f64(p+16,size);f64(p+24,node);
    f32(p+40,1u);f32(p+52,0040755u);f64(p+72,1u);
    for(unsigned i=0;i<4u;++i)f64(p+112u+i*12u,now);
}
static uint32_t hash_name(const char *name)
{
    uint32_t crc=UINT32_MAX-1u;
    for(;*name;++name) {
        crc^=(uint8_t)*name;
        for(unsigned i=0;i<8u;++i)crc=(crc>>1)^
            (UINT32_C(0x82f63b78)&(0u-(crc&1u)));
    }
    return crc;
}
static int format_impl(const IfsFsHostRuntimeV2 *h,const char *label)
{
    /* UUIDs: filesystem, device, chunk tree, top-level subvolume. Unique for every format. */
    uint8_t ids[64],sb[4096]={0},dev[98]={0},system[80]={0},mixed[80]={0},data[80]={0};
    int rc=ifs_fs_host_random_bytes_v2(h,ids,sizeof(ids));
    if(rc!=IFS_FS_OK)return rc;
    for(unsigned i=0;i<4u;++i) {
        ids[i*16u+6]=(uint8_t)((ids[i*16u+6]&15u)|64u);
        ids[i*16u+8]=(uint8_t)((ids[i*16u+8]&63u)|128u);
    }
    uint64_t now=h->realtime_ns?h->realtime_ns(h->context)/1000000000ull:0u;
    const uint64_t total=h->volume_bytes;
    const bool separate=total>=(UINT64_C(512)<<20);
    const uint32_t node=separate?FMT_MAX_NODE:FMT_SECTOR;
    const uint64_t limit=total<(UINT64_C(256)<<30)?total:(UINT64_C(256)<<30);
    const uint64_t data_len=separate?(limit-FMT_DATA)&~UINT64_C(65535):0u;
    const uint64_t mirrors[]={UINT64_C(65536), UINT64_C(64)<<20, UINT64_C(256)<<30};
    unsigned mirror_count=0;
    while (mirror_count < sizeof(mirrors)/sizeof(mirrors[0]) &&
           mirrors[mirror_count] <= total && sizeof(sb) <= total-mirrors[mirror_count])
        ++mirror_count;
    const uint64_t owners[]={3u,1u,2u,4u,5u,7u,9u,10u,FMT_RELOC};
    const uint64_t addr[]={FMT_SYSTEM,FMT_MIXED,FMT_MIXED+node,
        FMT_MIXED+2u*node,FMT_MIXED+3u*node,
        FMT_MIXED+4u*node,FMT_MIXED+5u*node,FMT_MIXED+6u*node,
        FMT_MIXED+7u*node};
    const unsigned trees=sizeof(owners)/sizeof(owners[0]);
    FormatLeaf *leaf=h->allocate(h->context,sizeof(*leaf));
    if(!leaf)return IFS_FS_NO_MEMORY;
    leaf->node=node;
    uint8_t *v;
#define ITEM(o,t,f,n) do {v=leaf_item(leaf,(o),(t),(f),(n)); \
    if(!v){rc=IFS_FS_CORRUPT;goto done;}}while(0)
#define COMMIT() do {rc=leaf_commit(h,leaf);if(rc!=IFS_FS_OK)goto done;}while(0)
    /* Retire every old mirror before reusing its referenced tree blocks. */
    for (unsigned i=0; i<mirror_count; ++i) {
        rc=fwrite_at(h,mirrors[i],sb,sizeof(sb));
        if(rc!=IFS_FS_OK)goto done;
    }
    if(h->flush(h->context)!=0){rc=IFS_FS_IO_ERROR;goto done;}
    chunk_record(system,ids,FMT_SYSTEM,FMT_SYSTEM_LEN,2u);
    chunk_record(mixed,ids,FMT_MIXED,FMT_MIXED_LEN,separate?4u:5u);
    if(separate)chunk_record(data,ids,FMT_DATA,data_len,1u);
    f64(dev,1u);f64(dev+8,total);f64(dev+16,FMT_SYSTEM_LEN+FMT_MIXED_LEN+data_len);
    f32(dev+24,FMT_SECTOR);f32(dev+28,FMT_SECTOR);f32(dev+32,FMT_SECTOR);
    memcpy(dev+66,ids+16,16u);memcpy(dev+82,ids,16u);
    leaf_begin(leaf,ids,addr[0],3u);
    ITEM(1u,216u,1u,sizeof(dev));memcpy(v,dev,sizeof(dev));
    ITEM(256u,228u,FMT_SYSTEM,sizeof(system));memcpy(v,system,sizeof(system));
    ITEM(256u,228u,FMT_MIXED,sizeof(mixed));memcpy(v,mixed,sizeof(mixed));
    if(separate){ITEM(256u,228u,FMT_DATA,sizeof(data));memcpy(v,data,sizeof(data));}
    COMMIT();

    /* Root tree: extent/dev/fs/csum/relocation root items, and default
     * subvolume link in the root-tree directory (object six). */
    leaf_begin(leaf,ids,addr[1],1u);
    for(unsigned i=2u;i<trees;++i) {
        if(i==4u) {
            ITEM(5u,12u,6u,17u);f16(v+8,7u);memcpy(v+10,"default",7u);
        }
        if(i==5u) {
            ITEM(6u,1u,0u,160u);inode_record(v,14u,now,node);
            ITEM(6u,12u,6u,12u);f16(v+8,2u);memcpy(v+10,"..",2u);
            ITEM(6u,84u,hash_name("default"),37u);
            fkey(v,5u,132u,UINT64_MAX);f64(v+17,1u);f16(v+27,7u);
            v[29]=2u;memcpy(v+30,"default",7u);
        }
        ITEM(owners[i],132u,0u,439u);
        f64(v+160,1u);f64(v+168,(owners[i]==5u||owners[i]==FMT_RELOC)?256u:0u);
        f64(v+176,addr[i]);f64(v+192,node);f32(v+216,1u);
        f64(v+239,1u);
        if(owners[i]==5u||owners[i]==FMT_RELOC)inode_record(v,0u,now,node);
        if(owners[i]==5u) {
            memcpy(v+247u,ids+48u,16u);
            f64(v+295u,1u);f64(v+303u,1u);
            f64(v+327u,now);f64(v+339u,now);
        }
    }
    COMMIT();
    /* Allocation accounting includes every tree and both block groups.
     * Inline root backrefs allow independent root-item consistency checking. */
    leaf_begin(leaf,ids,addr[2],2u);
    for(unsigned i=0;i<trees;++i) {
        ITEM(addr[i],169u,0u,33u);f64(v,1u);f64(v+8,1u);f64(v+16,2u);
        /* Inline root backreference is required by root-item checking. */
        v[24]=176u;f64(v+25,owners[i]);
        if(i==0u||i==1u) {
            ITEM(addr[i],192u,i?FMT_MIXED_LEN:FMT_SYSTEM_LEN,24u);
            f64(v,i?(trees-1u)*node:node);f64(v+8,256u);f64(v+16,i?(separate?4u:5u):2u);
        }
    }
    if(separate){
        ITEM(FMT_DATA,192u,data_len,24u);f64(v+8,256u);f64(v+16,1u);
    }
    COMMIT();
    leaf_begin(leaf,ids,addr[3],4u);
    for(unsigned i=0;i<(separate?3u:2u);++i) {
        const uint64_t at=i==2u?FMT_DATA:i?FMT_MIXED:FMT_SYSTEM;
        ITEM(1u,204u,at,48u);f64(v,3u);f64(v+8,256u);
        f64(v+16,at);f64(v+24,i==2u?data_len:i?FMT_MIXED_LEN:FMT_SYSTEM_LEN);
        memcpy(v+32,ids+32,16u);
    }
    COMMIT();
    for(unsigned i=4u;i<trees;++i) {
        leaf_begin(leaf,ids,addr[i],owners[i]);
        if(owners[i]==9u) {
            ITEM(le64(ids+48u),251u,le64(ids+56u),8u);
            f64(v,5u);
        } else if(owners[i]==10u) {
            /* Each initial block group has one contiguous free run after
             * the tree blocks. FREE_SPACE_EXTENT records carry no payload. */
            ITEM(FMT_SYSTEM,198u,FMT_SYSTEM_LEN,8u);f32(v,1u);
            ITEM(FMT_SYSTEM+node,199u,FMT_SYSTEM_LEN-node,0u);
            const uint64_t occupied=(trees-1u)*node;
            ITEM(FMT_MIXED,198u,FMT_MIXED_LEN,8u);f32(v,1u);
            ITEM(FMT_MIXED+occupied,199u,FMT_MIXED_LEN-occupied,0u);
            if(separate){
                ITEM(FMT_DATA,198u,data_len,8u);f32(v,1u);
                ITEM(FMT_DATA,199u,data_len,0u);
            }
        } else if(owners[i]!=7u) {
            ITEM(256u,1u,0u,160u);inode_record(v,0u,now,node);
            ITEM(256u,12u,256u,12u);f16(v+8,2u);memcpy(v+10,"..",2u);
        }
        COMMIT();
    }
    if(h->flush(h->context)!=0){rc=IFS_FS_IO_ERROR;goto done;}
    memcpy(sb+32,ids,16u);f64(sb+56,1u);memcpy(sb+64,"_BHRfS_M",8u);
    f64(sb+72,1u);f64(sb+80,addr[1]);f64(sb+88,addr[0]);
    f64(sb+112,total);f64(sb+120,trees*node);f64(sb+128,6u);f64(sb+136,1u);
    f32(sb+144,FMT_SECTOR);f32(sb+148,node);f32(sb+152,node);
    f32(sb+156,FMT_SECTOR);f32(sb+160,97u);f64(sb+164,1u);
    f64(sb+180,3u); /* free-space tree present and current */
    f64(sb+188,separate?0x102u:0x106u); /* default subvol, skinny metadata */
    memcpy(sb+201,dev,sizeof(dev));memcpy(sb+299,label,strlen(label));
    f64(sb+555,UINT64_MAX);f64(sb+563,1u);
    /* Seed the first recovery slot with the generation actually published.
     * The other three slots have no earlier transactions to describe. */
    uint8_t *backup=sb+811u+2048u;
    const uint64_t backup_roots[]={addr[1],addr[0],addr[2],addr[4],addr[3],addr[5]};
    for(unsigned i=0;i<sizeof(backup_roots)/sizeof(backup_roots[0]);++i) {
        f64(backup+16u*i,backup_roots[i]);
        f64(backup+16u*i+8u,1u);
    }
    f64(backup+96u,total);
    f64(backup+104u,trees*node);
    f64(backup+112u,1u);
    fkey(sb+811,256u,228u,FMT_SYSTEM);memcpy(sb+828,system,80u);
    for (unsigned i=mirror_count; i; --i) {
        f64(sb+48,mirrors[i-1]);
        btrfs_seal_super(0,sb);
        rc=fwrite_at(h,mirrors[i-1],sb,sizeof(sb));
        if(rc!=IFS_FS_OK)goto done;
        if(h->flush(h->context)!=0) {
            if(i==1) {
                memset(sb,0,sizeof(sb));
                for(unsigned j=0;j<mirror_count;++j)
                    (void)ifs_fs_host_write_bytes_v2(h,mirrors[j],sb,sizeof(sb));
                (void)h->flush(h->context);
            }
            rc=IFS_FS_IO_ERROR;
            goto done;
        }
    }
    BtrfsReader *reader=NULL;
    rc=btrfs_reader_open(h,&reader);
    if(rc==IFS_FS_OK)btrfs_reader_close(reader);
done:
    h->release(h->context,leaf);
    return rc;
#undef ITEM
#undef COMMIT
}
static int format_volume(const IfsFsHostRuntimeV2 *h,uint32_t variant,
                          const char *label,uint32_t flags)
{
    if(!ifs_fs_host_v2_valid(h))return IFS_FS_INVALID;
    if((h->capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(h->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
       !(h->capabilities&IFS_FS_HOST_DURABLE))return IFS_FS_ACCESS;
    if(variant!=1u || flags || h->logical_sector_bytes>FMT_SECTOR ||
       h->volume_bytes%FMT_SECTOR || h->volume_bytes<128ull*1024u*1024u ||
       h->volume_bytes>(uint64_t)INT64_MAX)return IFS_FS_UNSUPPORTED;
    if(!label)label="";
    if(strlen(label)>255u || strchr(label,'/'))return IFS_FS_INVALID;
    if(atomic_flag_test_and_set_explicit(&format_gate,memory_order_acquire))return IFS_FS_BUSY;
    int rc=IFS_FS_OK;
    lock_mounts();
    for(unsigned i=0;i<IFS_FS_RO_MAX_SESSIONS_V2;++i)
        if(mounts[i].reader){rc=IFS_FS_BUSY;break;}
    unlock_mounts();
    if(rc==IFS_FS_OK)rc=format_impl(h,label);
    atomic_flag_clear_explicit(&format_gate,memory_order_release);
    return rc;
}
static int format_profile(IfsFsFormatProfileV2 *profile)
{
    if(!profile || profile->structure_bytes<sizeof(*profile))return IFS_FS_INVALID;
    *profile=(IfsFsFormatProfileV2){.structure_bytes=sizeof(*profile),
        .flags=IFS_FS_FORMAT_ACCEPTS_LABEL|IFS_FS_FORMAT_REQUIRE_CHECK,
        .format_variant=1u,.probe_variant=1u,.exact_block_bytes=FMT_SECTOR,
        .layout=IFS_FS_LAYOUT_MULTI_EXTENT,
        .minimum_bytes=128ull*1024u*1024u,
        .recommended_bytes=1024ull*1024u*1024u,
        .maximum_bytes=(uint64_t)INT64_MAX & ~(uint64_t)(FMT_SECTOR-1u)};
    return IFS_FS_OK;
}
static const IfsFsFormatProfileOpsV2 format_profile_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(format_profile_ops),
        IFS_FS_GROUP_FORMAT_PROFILE,0u,IFS_FS_FORMAT_PROFILE_DEFAULT},
    .get_default=format_profile
};
#endif
static int mount_volume(const IfsFsHostRuntimeV2 *h,void **handle,IfsFsVolumeInfoV2 *info)
{
#ifndef IFS_BTRFS_FIRMWARE
    if(atomic_flag_test_and_set_explicit(&format_gate,memory_order_acquire)) {
        if(handle)*handle=NULL;
        return IFS_FS_BUSY;
    }
#endif
    int rc=mount_volume_impl(h,handle,info);
#ifndef IFS_BTRFS_FIRMWARE
    atomic_flag_clear_explicit(&format_gate,memory_order_release);
#endif
    return rc;
}

/* Hold the session pin while returning the verified superblock label. */
static int volume_label(void *handle,char *out,uint32_t capacity,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0u;
    Mount *m=acquire(handle);
    return m ? finished(m,btrfs_reader_label(m->reader,out,capacity,bytes)) : IFS_FS_INVALID;
}
static int set_volume_label(void *handle,const char *label)
{
    int rc;Mount *m=begin_mutation(handle,&rc);if(!m)return rc;
    rc=btrfs_reader_set_label(m->reader,label);
    return finish_mutation(m,rc);
}
static int sync_volume(void *handle)
{
    Mount *m=acquire(handle);return m?finished(m,btrfs_reader_sync(m->reader)):IFS_FS_INVALID;
}
static int check_volume(void *handle,uint32_t flags,uint64_t *errors)
{
    if(!errors || flags)return IFS_FS_INVALID;
    *errors=0u;
    Mount *m=acquire(handle);if(!m)return IFS_FS_INVALID;
    BtrfsReader *verification=NULL;
    int rc=btrfs_reader_open(&m->host,&verification);
    if(rc==IFS_FS_OK)rc=btrfs_reader_check_superblocks(verification,errors);
    else if(rc==IFS_FS_CORRUPT){*errors=1u;rc=IFS_FS_OK;}
    if(verification)btrfs_reader_close(verification);
    return finished(m,rc);
}
#ifndef IFS_BTRFS_FIRMWARE
static int resize_volume(void *,uint64_t,uint32_t);
static int trim_volume(void *handle,uint64_t offset,uint64_t length)
{
    int rc;
    Mount *m=begin_mutation(handle,&rc);
    if(!m)return rc;
    return finish_mutation(m,btrfs_reader_trim(m->reader,offset,length));
}
#endif
static int scrub_volume(void *handle,uint32_t flags,uint64_t *errors)
{
    if(!errors || flags)return IFS_FS_INVALID;
    *errors=0;
    Mount *m=acquire(handle);
    return m ? finished(m,btrfs_reader_scrub(m->reader,errors)) : IFS_FS_INVALID;
}
static int repair_volume(void *handle,uint32_t flags,uint64_t *repairs)
{
    if(!repairs || flags)return IFS_FS_INVALID;
    *repairs=0u;int rc;Mount *m=begin_mutation(handle,&rc);if(!m)return rc;
    rc=btrfs_reader_repair(m->reader,repairs);
    return finish_mutation(m,rc);
}
static const IfsFsVolumeOpsV2 volume_ops = {
    .header = {IFS_FS_GROUP_ABI_V2, sizeof(IfsFsVolumeOpsV2), IFS_FS_GROUP_VOLUME, 0u,
               IFS_FS_VOLUME_QUERY | IFS_FS_VOLUME_LABEL_GET | IFS_FS_VOLUME_LABEL_SET |
               IFS_FS_VOLUME_SYNC |
               IFS_FS_VOLUME_CHECK | IFS_FS_VOLUME_SCRUB | IFS_FS_VOLUME_REPAIR
#ifndef IFS_BTRFS_FIRMWARE
               | IFS_FS_VOLUME_RESIZE | IFS_FS_VOLUME_TRIM | IFS_FS_VOLUME_FORMAT
#endif
    },
    .query = query_volume, .label=volume_label,.set_label=set_volume_label,
    .sync=sync_volume,.check=check_volume,.scrub=scrub_volume,.repair=repair_volume
#ifndef IFS_BTRFS_FIRMWARE
    ,.resize = resize_volume, .trim = trim_volume, .format = format_volume
#endif
};
static int list_snapshot(void *handle,uint32_t index,IfsFsSnapshotV2 *out)
{
    Mount *m=acquire(handle);
    return m?finished(m,btrfs_reader_snapshot(m->reader,index,out)):IFS_FS_INVALID;
}
#ifndef IFS_BTRFS_FIRMWARE
static int revert_snapshot(void *,uint64_t,uint32_t);
static int delete_snapshot(void *,uint64_t);
static int create_snapshot(void *,const char *,uint64_t *);
#endif
static const IfsFsSnapshotOpsV2 snapshot_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(snapshot_ops),IFS_FS_GROUP_SNAPSHOTS,0u,
        IFS_FS_SNAPSHOT_LIST
#ifndef IFS_BTRFS_FIRMWARE
        |IFS_FS_SNAPSHOT_CREATE|IFS_FS_SNAPSHOT_DELETE|IFS_FS_SNAPSHOT_REVERT
#endif
    },.list=list_snapshot,
#ifndef IFS_BTRFS_FIRMWARE
    .create=create_snapshot,.remove=delete_snapshot,.revert=revert_snapshot,
#endif
};
#ifndef IFS_BTRFS_FIRMWARE
static int allocation_map(void *handle,uint64_t first,IfsFsAllocationRangeV2 *out,
                          uint32_t capacity,uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0;
    Mount *m=acquire(handle);
    return m ? finished(m,btrfs_reader_allocation(m->reader,first,out,capacity,written))
             : IFS_FS_INVALID;
}
static const IfsFsAllocationOpsV2 allocation_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(allocation_ops),IFS_FS_GROUP_ALLOCATION,0,
             IFS_FS_ALLOCATION_MAP},.map=allocation_map
};
static int map_file(void *handle,const char *path,uint64_t first,
                    IfsFsExtentV2 *out,uint32_t capacity,uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0u;
    Mount *m=acquire(handle);
    return m?finished(m,btrfs_reader_map(m->reader,path,first,out,capacity,written)):
             IFS_FS_INVALID;
}
static int plan_file(void *volume,const char *path,uint32_t policy,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    Mount *m=acquire(volume);
    if(!m)return IFS_FS_INVALID;
    BtrfsPlan *plan=NULL;
    int rc=btrfs_reader_plan(m->reader,path,policy,&plan);
    if(rc==IFS_FS_OK) {
        lock_mounts();
        if(m->plan || next_handle_token==UINTPTR_MAX)rc=IFS_FS_BUSY;
        else {
            m->plan_token=++next_handle_token;
            m->plan=plan;plan=NULL;*out=(void *)m->plan_token;
        }
        unlock_mounts();
        if(plan)m->host.release(m->host.context,plan);
    }
    return finished(m,rc);
}
static BtrfsPlan *pin_plan(Mount *m,void *token)
{
    lock_mounts();
    BtrfsPlan *plan=m->plan;
    if(!plan || m->plan_token!=(uintptr_t)token || m->plan_busy || m->plan_retired)plan=NULL;
    else m->plan_busy=true;
    unlock_mounts();return plan;
}
static void unpin_plan(Mount *m)
{
    lock_mounts();
    m->plan_busy=false;
    BtrfsPlan *released=NULL;
    if(m->plan_retired) {
        released=m->plan;m->plan=NULL;m->plan_retired=false;m->plan_token=0;
    }
    unlock_mounts();
    if(released)m->host.release(m->host.context,released);
}
static void release_plan(void *volume,void *token)
{
    lock_mounts();
    Mount *m=find_mount(volume);
    BtrfsPlan *released=NULL;
    IfsFsHostRuntimeV2 host;
    if(m && m->plan && m->plan_token==(uintptr_t)token) {
        if(m->plan_busy)m->plan_retired=true;
        else {host=m->host;released=m->plan;m->plan=NULL;m->plan_token=0;}
    }
    unlock_mounts();
    if(released)host.release(host.context,released);
}
static int execute_plan(void *,void *,uint64_t *);
static int verify_plan(void *volume,void *token)
{
    Mount *m=acquire(volume);if(!m)return IFS_FS_INVALID;
    BtrfsPlan *plan=pin_plan(m,token);
    int rc=plan?btrfs_reader_verify_plan(m->reader,plan):IFS_FS_INVALID;
    if(plan)unpin_plan(m);
    return finished(m,rc);
}
static const IfsFsDefragOpsV2 defrag_ops={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(defrag_ops),IFS_FS_GROUP_DEFRAG,0u,
             IFS_FS_DEFRAG_MAP|IFS_FS_DEFRAG_PLAN|IFS_FS_DEFRAG_EXECUTE|
             IFS_FS_DEFRAG_VERIFY|IFS_FS_DEFRAG_RECOVER},
    .map=map_file,.plan=plan_file,.execute=execute_plan,.verify=verify_plan,
    .recover=repair_volume,.release_plan=release_plan
};
#endif
#ifndef IFS_BTRFS_FIRMWARE
static Mount *begin_tree_change(void *volume,int *rc)
{
    if(atomic_flag_test_and_set_explicit(&format_gate,memory_order_acquire)) {
        *rc=IFS_FS_BUSY;return NULL;
    }
    Mount *m=begin_mutation(volume,rc);
    if(m) {
        lock_mounts();bool open=m->handles!=NULL;unlock_mounts();
        if(!open)return m;
        *rc=finish_mutation(m,IFS_FS_BUSY);
    }
    atomic_flag_clear_explicit(&format_gate,memory_order_release);
    return NULL;
}
static int finish_tree_change(Mount *m,int rc)
{
    finish_mutation(m,rc);
    atomic_flag_clear_explicit(&format_gate,memory_order_release);
    return rc;
}
static int rename_entry(void *volume,const char *old_path,const char *new_path)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_rename(m->reader,old_path,new_path)) : rc;
}
static int resize_volume(void *volume,uint64_t bytes,uint32_t flags)
{
    int rc;Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_resize(m->reader,bytes,flags)) : rc;
}
static int revert_snapshot(void *volume,uint64_t id,uint32_t flags)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_revert_snapshot(m->reader,id,flags)) : rc;
}
static int delete_snapshot(void *volume,uint64_t id)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_delete_snapshot(m->reader,id)) : rc;
}
static int create_snapshot(void *volume,const char *label,uint64_t *id)
{
    if(!id)return IFS_FS_INVALID;
    *id=0;
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_create_snapshot(m->reader,label,id)) : rc;
}
static int remove_entry(void *volume,const char *path)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_remove(m->reader,path)) : rc;
}
/* Resolve the parent separately so exclusive creation observes a final
 * symlink itself, even when that link's target does not exist. */
static int open_mutating(void *volume,const char *path,uint32_t flags,void **out)
{
    if(!path || *path!='/')return IFS_FS_INVALID;
    const char *base=path;
    for(const char *p=path;*p;++p)if(*p=='/')base=p+1;
    size_t length=strlen(base),prefix=(size_t)(base-path);
    if(!length || length>255 || (length==1 && *base=='.') ||
       (length==2 && !memcmp(base,"..",2)))return IFS_FS_INVALID;
    if(atomic_flag_test_and_set_explicit(&format_gate,memory_order_acquire))return IFS_FS_BUSY;
    int rc;
    Mount *m=begin_mutation(volume,&rc);
    if(!m) {atomic_flag_clear_explicit(&format_gate,memory_order_release);return rc;}
    char *parent=NULL,*resolved=NULL,*candidate=NULL,*target=NULL;
    uint64_t size;
    if((m->host.capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(m->host.capabilities&IFS_FS_HOST_EXCLUSIVE) || !(m->host.capabilities&IFS_FS_HOST_DURABLE)) {
        rc=IFS_FS_ACCESS;goto done;
    }
    parent=m->host.allocate(m->host.context,prefix+1);
    if(!parent){rc=IFS_FS_NO_MEMORY;goto done;}
    memcpy(parent,path,prefix);parent[prefix==1?1:prefix-1]=0;
    bool nofollow=(flags&IFS_FS_OPEN_NOFOLLOW)!=0;
    /* NOFOLLOW governs the final component only. Intermediate symlinks are
     * ordinary namespace traversal and must resolve before creation. */
    rc=btrfs_reader_open_path(m->reader,parent,false,true,&resolved,&size);
    if(rc!=IFS_FS_OK)goto done;
    size_t used=strlen(resolved);
    if(used>SIZE_MAX-length-2){rc=IFS_FS_NO_SPACE;goto done;}
    candidate=m->host.allocate(m->host.context,used+length+2);
    if(!candidate){rc=IFS_FS_NO_MEMORY;goto done;}
    memcpy(candidate,resolved,used);
    if(used!=1)candidate[used++]='/';
    memcpy(candidate+used,base,length+1);
    char name[256];
    IfsFsEntryV2 entry={.structure_bytes=sizeof(entry),.name=name,.name_capacity=sizeof(name)};
    rc=btrfs_reader_stat_nofollow(m->reader,candidate,&entry);
    bool create=rc==IFS_FS_NOT_FOUND && (flags&IFS_FS_OPEN_CREATE);
    if(!create && rc!=IFS_FS_OK)goto done;
    if(!create && (flags&IFS_FS_OPEN_EXCLUSIVE)){rc=IFS_FS_EXISTS;goto done;}
    if(create) { target=candidate;candidate=NULL;size=0; }
    else {
        rc=btrfs_reader_open_path(m->reader,candidate,nofollow,false,&target,&size);
        /* O_CREAT follows a final symlink. If its target is the only missing
         * component, create the native file at that resolved target. */
        if(rc==IFS_FS_NOT_FOUND && (flags&IFS_FS_OPEN_CREATE) && !nofollow) {
            rc=btrfs_reader_create_path(m->reader,candidate,&target);
            if(rc==IFS_FS_OK){create=true;size=0;}
        }
        if(rc!=IFS_FS_OK)goto done;
    }
    rc=allocate_open(m,target,flags,0,size,out);
    if(rc!=IFS_FS_OK)goto done;
    if(create)rc=btrfs_reader_create(m->reader,target,IFS_FS_ENTRY_FILE,NULL);
    else if(flags&IFS_FS_OPEN_TRUNCATE)rc=btrfs_reader_change_data(m->reader,target,0,NULL,0,true);
    if(rc!=IFS_FS_OK){close_file(volume,*out);*out=NULL;}
done:
    if(parent)m->host.release(m->host.context,parent);
    if(resolved)m->host.release(m->host.context,resolved);
    if(candidate)m->host.release(m->host.context,candidate);
    if(target)m->host.release(m->host.context,target);
    return finish_tree_change(m,rc);
}
static int change_open_data(void *volume,void *file,uint64_t offset,const void *data,
                            uint32_t bytes,bool truncate)
{
    if(atomic_flag_test_and_set_explicit(&format_gate,memory_order_acquire))return IFS_FS_BUSY;
    int rc;Mount *m=begin_mutation(volume,&rc);
    if(m) {
        lock_mounts();
        OpenHandle *state=find_open(m,file,0);
        if(state)state->active=1;
        unlock_mounts();
        if(!state)rc=IFS_FS_INVALID;
        else {
            rc=(state->flags&IFS_FS_OPEN_WRITE)?
                btrfs_reader_change_data(m->reader,state->path,offset,data,bytes,truncate):
                IFS_FS_ACCESS;
            lock_mounts();state->active=0;unlock_mounts();
        }
        finish_mutation(m,rc);
    }
    atomic_flag_clear_explicit(&format_gate,memory_order_release);
    return rc;
}
static int pwrite_file(void *volume,void *file,uint64_t offset,const void *data,
                       uint32_t bytes,uint32_t *written)
{
    if(!written || (!data && bytes))return IFS_FS_INVALID;
    *written=0;
    int rc=change_open_data(volume,file,offset,data,bytes,false);
    if(rc==IFS_FS_OK)*written=bytes;
    return rc;
}
static int resize_file(void *volume,void *file,uint64_t size)
{
    return change_open_data(volume,file,size,NULL,0,true);
}
static int execute_plan(void *volume,void *token,uint64_t *moved)
{
    if(!moved)return IFS_FS_INVALID;
    *moved=0;
    int rc;Mount *m=begin_tree_change(volume,&rc);
    if(!m)return rc;
    BtrfsPlan *plan=pin_plan(m,token);
    rc=plan?btrfs_reader_execute(m->reader,plan,moved):IFS_FS_INVALID;
    if(plan)unpin_plan(m);
    return finish_tree_change(m,rc);
}
static int create_entry(void *volume,const char *path,uint32_t type)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_create(m->reader,path,type,NULL)) : rc;
}
static int set_metadata(void *volume,const char *path,const IfsFsMetadataV2 *update)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_set_metadata(m->reader,path,update)) : rc;
}
static int set_xattr(void *volume,const char *path,const char *key,const void *data,
                     uint32_t bytes,uint32_t flags)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_set_xattr(m->reader,path,key,data,bytes,flags)) : rc;
}
static int set_acl(void *volume,const char *path,const void *data,uint32_t bytes)
{
    return set_xattr(volume,path,"system.posix_acl_access",data,bytes,0);
}
static int create_hardlink(void *volume,const char *existing,const char *path)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_hardlink(m->reader,existing,path)) : rc;
}
static int create_symlink(void *volume,const char *path,const char *target)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_create(m->reader,path,IFS_FS_ENTRY_LINK,target)) : rc;
}
static int write_file(void *volume,const char *path,uint64_t offset,const void *data,uint32_t bytes)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_change_data(m->reader,path,offset,data,bytes,false)) : rc;
}
static int truncate_file(void *volume,const char *path,uint64_t size)
{
    int rc; Mount *m=begin_tree_change(volume,&rc);
    return m ? finish_tree_change(m,btrfs_reader_change_data(m->reader,path,size,NULL,0,true)) : rc;
}
#endif
static const IfsFsCoreOpsV2 core = {
    .header = {IFS_FS_GROUP_ABI_V2, sizeof(IfsFsCoreOpsV2), IFS_FS_GROUP_CORE, 0u,
               IFS_FS_CORE_PROBE | IFS_FS_CORE_MOUNT | IFS_FS_CORE_STAT | IFS_FS_CORE_LIST |
                   IFS_FS_CORE_READ
#ifndef IFS_BTRFS_FIRMWARE
                   | IFS_FS_CORE_CREATE | IFS_FS_CORE_RENAME | IFS_FS_CORE_REMOVE | IFS_FS_CORE_WRITE | IFS_FS_CORE_TRUNCATE
#endif
    },
    .probe = probe,
    .mount = mount_volume,
    .unmount = unmount_volume,
    .stat = stat_file,
    .directory_entry = list_directory,
    .read = read_file,
#ifndef IFS_BTRFS_FIRMWARE
    .create = create_entry, .rename = rename_entry, .remove = remove_entry, .write = write_file, .truncate = truncate_file,
#endif
};
static const IfsFsGroupHeaderV2 *query(uint32_t group, uint32_t lo, uint32_t hi)
{
    if (lo > IFS_FS_GROUP_ABI_V2 || hi < IFS_FS_GROUP_ABI_V2)
        return NULL;
    if (group == IFS_FS_GROUP_CORE)
        return &core.header;
    if (group == IFS_FS_GROUP_HANDLES)
        return &handle_ops.header;
    if (group == IFS_FS_GROUP_VOLUME)
        return &volume_ops.header;
    if (group == IFS_FS_GROUP_METADATA) return &metadata_ops.header;
    if(group==IFS_FS_GROUP_SNAPSHOTS)return &snapshot_ops.header;
#ifndef IFS_BTRFS_FIRMWARE
    if(group==IFS_FS_GROUP_ALLOCATION)return &allocation_ops.header;
    if(group==IFS_FS_GROUP_DEFRAG)return &defrag_ops.header;
    if(group==IFS_FS_GROUP_FORMAT_PROFILE)return &format_profile_ops.header;
#endif
    return NULL;
}
static const IfsFsModuleApiV2 api = {
    .abi_version = IFS_FS_COMMON_ABI_V2,
    .structure_bytes = sizeof(IfsFsModuleApiV2),
    .format_id = "btrfs",
#ifdef IFS_BTRFS_FIRMWARE
    .runtime_profiles = IFS_FS_PROFILE_FREESTANDING | IFS_FS_PROFILE_FIRMWARE,
#else
    .runtime_profiles = IFS_FS_PROFILE_HOSTED,
#endif
    .group_mask = IFS_FS_GROUP_BIT(IFS_FS_GROUP_HANDLES) |
                  IFS_FS_GROUP_BIT(IFS_FS_GROUP_CORE) | IFS_FS_GROUP_BIT(IFS_FS_GROUP_VOLUME) |
                  IFS_FS_GROUP_BIT(IFS_FS_GROUP_METADATA) |
                  IFS_FS_GROUP_BIT(IFS_FS_GROUP_SNAPSHOTS)
#ifndef IFS_BTRFS_FIRMWARE
                  |IFS_FS_GROUP_BIT(IFS_FS_GROUP_ALLOCATION)
                  |IFS_FS_GROUP_BIT(IFS_FS_GROUP_DEFRAG)
                  |IFS_FS_GROUP_BIT(IFS_FS_GROUP_FORMAT_PROFILE)
#endif
                  ,
    .query_group = query};
__attribute__((visibility("default"))) const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void)
{
    return &api;
}
