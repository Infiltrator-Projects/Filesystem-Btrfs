/* SPDX-License-Identifier: GPL-3.0-or-later
 * Read-only Btrfs trees over partition-relative Common V2 I/O. Disk keys
 * are ordered tuples. Logical bytenrs are never physical device offsets.
 */
#include "btrfs_reader.h"
#include <infiltratr/endian.h>
#include <string.h>
#include "btrfs_inflate.h"
#include "btrfs_lzo.h"
#include "btrfs_codec.h"

#define le16 infiltratr_load_le16
#define le32 infiltratr_load_le32
#define le64 infiltratr_load_le64

/* Native inode flags stored in btrfs_inode_item::flags.  Common V2 exposes
 * the on-disk value through metadata.attributes; only the flags which Linux
 * permits FS_IOC_SETFLAGS to change without rewriting file data are mutable
 * through the generic metadata setter. */
#define BTRFS_INODE_NODATASUM  (UINT32_C(1) << 0)
#define BTRFS_INODE_NODATACOW  (UINT32_C(1) << 1)
#define BTRFS_INODE_READONLY   (UINT32_C(1) << 2)
#define BTRFS_INODE_NOCOMPRESS (UINT32_C(1) << 3)
#define BTRFS_INODE_PREALLOC   (UINT32_C(1) << 4)
#define BTRFS_INODE_SYNC       (UINT32_C(1) << 5)
#define BTRFS_INODE_IMMUTABLE  (UINT32_C(1) << 6)
#define BTRFS_INODE_APPEND     (UINT32_C(1) << 7)
#define BTRFS_INODE_NODUMP     (UINT32_C(1) << 8)
#define BTRFS_INODE_NOATIME    (UINT32_C(1) << 9)
#define BTRFS_INODE_DIRSYNC    (UINT32_C(1) << 10)
#define BTRFS_INODE_COMPRESS   (UINT32_C(1) << 11)
#define BTRFS_INODE_ROOT_INIT  (UINT32_C(1) << 31)
#define BTRFS_INODE_FLAG_MASK \
    (BTRFS_INODE_NODATASUM | BTRFS_INODE_NODATACOW | BTRFS_INODE_READONLY | \
     BTRFS_INODE_NOCOMPRESS | BTRFS_INODE_PREALLOC | BTRFS_INODE_SYNC | \
     BTRFS_INODE_IMMUTABLE | BTRFS_INODE_APPEND | BTRFS_INODE_NODUMP | \
     BTRFS_INODE_NOATIME | BTRFS_INODE_DIRSYNC | BTRFS_INODE_COMPRESS | \
     BTRFS_INODE_ROOT_INIT)
#define BTRFS_INODE_MUTABLE_ATTRIBUTES \
    (BTRFS_INODE_SYNC | BTRFS_INODE_IMMUTABLE | BTRFS_INODE_APPEND | \
     BTRFS_INODE_NODUMP | BTRFS_INODE_NOATIME | BTRFS_INODE_DIRSYNC)
#define BTRFS_INODE_FILE_OPERATION_FLAGS \
    (BTRFS_INODE_NODATASUM | BTRFS_INODE_NODATACOW | BTRFS_INODE_NOCOMPRESS | \
     BTRFS_INODE_PREALLOC | BTRFS_INODE_COMPRESS | BTRFS_INODE_SYNC | BTRFS_INODE_APPEND | \
     BTRFS_INODE_NODUMP | BTRFS_INODE_NOATIME)
#define BTRFS_INODE_DIRECTORY_OPERATION_FLAGS \
    (BTRFS_INODE_NODATACOW | BTRFS_INODE_NOCOMPRESS | BTRFS_INODE_COMPRESS | \
     BTRFS_INODE_SYNC | BTRFS_INODE_APPEND | BTRFS_INODE_NODUMP | \
     BTRFS_INODE_NOATIME | BTRFS_INODE_DIRSYNC)
#define BTRFS_INODE_WRITE_PROTECTED \
    (BTRFS_INODE_READONLY | BTRFS_INODE_IMMUTABLE | BTRFS_INODE_APPEND)

enum {
    TREE_HEADER = 101,
    LEAF_SLOT = 25,
    NODE_SLOT = 33,
    KEY_SIZE = 17,
    INODE_ITEM = 1,
    XATTR_ITEM = 24,
    DIR_ITEM = 84,
    DIR_INDEX = 96,
    EXTENT_DATA = 108,
    EXTENT_CSUM = 128,
    ROOT_ITEM = 132,
    ROOT_BACKREF = 144,
    DEV_ITEM = 216,
    CHUNK_ITEM = 228,
    STOP = 3
};
typedef struct {
    uint64_t id;
    uint8_t type;
    uint64_t offset;
} Key;
typedef struct {
    uint64_t logical, generation, owner;
    uint8_t level;
} Tree;
typedef struct {
    uint64_t device, physical;
    size_t member;
} Stripe;
typedef struct {
    uint64_t logical, length, stripe_length, flags;
    Stripe *stripe;
    unsigned stripes, sub_stripes;
} Mapping;
typedef struct {
    uint64_t device, bytes, allocated;
    uint8_t uuid[16];
    IfsFsHostRuntimeV2 host;
    bool owned;
} Member;

static uint64_t mapping_profile(const Mapping *mapping)
{
    return mapping->flags & ~UINT64_C(7);
}

static unsigned mapping_data_stripes(const Mapping *mapping)
{
    const uint64_t profile = mapping_profile(mapping);
    if (profile == UINT64_C(0x08))
        return mapping->stripes;
    if (profile == UINT64_C(0x40))
        return mapping->stripes / 2u;
    if (profile == UINT64_C(0x80))
        return mapping->stripes - 1u;
    if (profile == UINT64_C(0x100))
        return mapping->stripes - 2u;
    return 1u;
}

static uint64_t mapping_stripe_span(const Mapping *mapping)
{
    unsigned data = mapping_data_stripes(mapping);
    return data ? mapping->length / data : 0u;
}
struct BtrfsReader {
    IfsFsHostRuntimeV2 host;
    uint8_t fsid[16], metadata_uuid[16], device_uuid[16];
    uint8_t label[256];
    uint32_t sector, node;
    unsigned checksum_type;
    uint64_t device, device_bytes, device_allocated, generation, root_inode,total,used;
    Tree roots, files, checksums, block_groups, free_space;
    Mapping *map;
    size_t mappings, capacity;
    Member *members;
    size_t member_count, member_capacity;
    uint64_t expected_members;
    bool implicit_holes, stale;
};
typedef int (*Visitor)(BtrfsReader *, Key, const uint8_t *, uint32_t, void *);

static Key disk_key(const uint8_t *p) { return (Key){le64(p), p[8], le64(p + 9)}; }
static int order(Key a, Key b)
{
    if (a.id != b.id)
        return a.id < b.id ? -1 : 1;
    if (a.type != b.type)
        return a.type < b.type ? -1 : 1;
    return a.offset < b.offset ? -1 : a.offset > b.offset;
}
static void *allocate(BtrfsReader *r, size_t size)
{
    return r->host.allocate(r->host.context, size);
}
static void release(BtrfsReader *r, void *p)
{
    if (p)
        r->host.release(r->host.context, p);
}

static int member_super(BtrfsReader *r, Member *member)
{
    uint8_t super[4096];
    const uint64_t mirrors[] = {UINT64_C(65536), UINT64_C(64) * 1024u * 1024u,
        UINT64_C(256) * 1024u * 1024u * 1024u};
    int failure = IFS_FS_NOT_FOUND;
    for (unsigned i = 0; i < sizeof(mirrors) / sizeof(mirrors[0]); ++i) {
        const uint64_t at = mirrors[i];
        if (at > member->host.volume_bytes || sizeof(super) > member->host.volume_bytes - at)
            continue;
        int rc = ifs_fs_host_read_bytes_v2(&member->host, at, super, sizeof(super));
        if (rc != IFS_FS_OK) {
            if (failure == IFS_FS_NOT_FOUND)
                failure = rc;
            continue;
        }
        if (memcmp(super + 64, "_BHRfS_M", 8u) ||
            !btrfs_digest_matches(le16(super + 196), super, super + 32, sizeof(super) - 32u) ||
            le64(super + 48) != at)
            continue;
        if (memcmp(super + 32, r->fsid, 16) || le64(super + 201) != member->device ||
            memcmp(super + 267, member->uuid, 16) ||
            memcmp(super + 283, r->metadata_uuid, 16))
            return IFS_FS_CORRUPT;
        if (le64(super + 72) != r->generation || le64(super + 80) != r->roots.logical ||
            le64(super + 112) != r->total || le64(super + 120) != r->used ||
            le64(super + 136) != r->expected_members || le32(super + 144) != r->sector ||
            le32(super + 148) != r->node || le16(super + 196) != r->checksum_type)
            return IFS_FS_CORRUPT;
        member->bytes = le64(super + 209);
        if (!member->bytes || member->bytes > member->host.volume_bytes)
            return IFS_FS_CORRUPT;
        return IFS_FS_OK;
    }
    return failure;
}

static int find_member(BtrfsReader *r, uint64_t device, const uint8_t uuid[16], Member **out)
{
    for (size_t i = 0; i < r->member_count; ++i) {
        Member *member = &r->members[i];
        if (member->device == device) {
            if (memcmp(member->uuid, uuid, 16))
                return IFS_FS_CORRUPT;
            *out = member;
            return IFS_FS_OK;
        }
        if (!memcmp(member->uuid, uuid, 16))
            return IFS_FS_CORRUPT;
    }
    if (!(r->host.capabilities & IFS_FS_HOST_MEMBERS) || !r->host.open_member ||
        r->member_count >= r->expected_members)
        return IFS_FS_UNSUPPORTED;
    if (r->member_count == r->member_capacity) {
        size_t count = r->member_capacity ? r->member_capacity * 2u : 4u;
        if (count < r->member_capacity || count > SIZE_MAX / sizeof(*r->members))
            return IFS_FS_NO_MEMORY;
        Member *next = allocate(r, count * sizeof(*next));
        if (!next)
            return IFS_FS_NO_MEMORY;
        if (r->members)
            memcpy(next, r->members, r->member_count * sizeof(*next));
        release(r, r->members);
        r->members = next;
        r->member_capacity = count;
    }
    Member *member = &r->members[r->member_count];
    memset(member, 0, sizeof(*member));
    member->device = device;
    memcpy(member->uuid, uuid, 16);
    int rc = r->host.open_member(r->host.context, r->fsid, device, uuid, &member->host);
    if (rc != IFS_FS_OK)
        return rc;
    member->owned = true;
    if (!ifs_fs_host_v2_valid(&member->host))
        rc = IFS_FS_INVALID;
    else if (!member->host.logical_sector_bytes ||
             r->sector % member->host.logical_sector_bytes)
        rc = IFS_FS_UNSUPPORTED;
    else
        rc = member_super(r, member);
    if (rc != IFS_FS_OK) {
        r->host.close_member(r->host.context, &member->host);
        memset(member, 0, sizeof(*member));
        return rc;
    }
    ++r->member_count;
    *out = member;
    return IFS_FS_OK;
}

static int add_chunk(BtrfsReader *r, Key key, const uint8_t *p, uint32_t size, void *unused)
{
    (void)unused;
    if (key.id != 256 || key.type != CHUNK_ITEM || size < 48)
        return IFS_FS_CORRUPT;
    Mapping m = {
        .logical = key.offset, .length = le64(p), .stripe_length = le64(p + 16),
        .flags = le64(p + 24), .stripes = le16(p + 44), .sub_stripes = le16(p + 46)};
    if (!m.stripes || size != 48u + 32u * m.stripes || !m.length || m.logical % r->sector ||
        m.length % r->sector || m.length > UINT64_MAX - m.logical || !m.stripe_length ||
        m.stripe_length % r->node || !(m.flags & 7u))
        return IFS_FS_CORRUPT;
    const uint64_t profile = m.flags & ~UINT64_C(7);
    unsigned required = 0;
    if (profile == 0)
        required = 1;
    else if (profile == UINT64_C(0x10) || profile == UINT64_C(0x20))
        required = 2;
    else if (profile == UINT64_C(0x200))
        required = 3;
    else if (profile == UINT64_C(0x400))
        required = 4;
    else if (profile == UINT64_C(0x08)) {
        if (m.stripes < 2u || m.sub_stripes > 1u)
            return IFS_FS_CORRUPT;
    } else if (profile == UINT64_C(0x40)) {
        if (m.sub_stripes != 2u || m.stripes < 2u || m.stripes % 2u)
            return IFS_FS_CORRUPT;
    } else if (profile == UINT64_C(0x80)) {
        if (m.stripes < 2u || m.sub_stripes > 1u)
            return IFS_FS_CORRUPT;
    } else if (profile == UINT64_C(0x100)) {
        if (m.stripes < 3u || m.sub_stripes > 1u)
            return IFS_FS_CORRUPT;
    } else
        return IFS_FS_UNSUPPORTED;
    if (required && (m.stripes != required || m.sub_stripes > 1u))
        return IFS_FS_CORRUPT;
    const unsigned data_stripes = mapping_data_stripes(&m);
    if (!data_stripes || m.stripe_length > UINT64_MAX / data_stripes ||
        m.length % (m.stripe_length * data_stripes))
        return IFS_FS_CORRUPT;
    const uint64_t stripe_span = mapping_stripe_span(&m);
    m.stripe = allocate(r, m.stripes * sizeof(*m.stripe));
    if (!m.stripe)
        return IFS_FS_NO_MEMORY;
    memset(m.stripe, 0, m.stripes * sizeof(*m.stripe));
    for (unsigned i = 0; i < m.stripes; ++i) {
        const uint8_t *stripe = p + 48 + i * 32;
        Member *member = NULL;
        int rc = find_member(r, le64(stripe), stripe + 16, &member);
        if (rc != IFS_FS_OK) {
            release(r, m.stripe);
            return rc;
        }
        m.stripe[i] = (Stripe){.device = member->device, .physical = le64(stripe + 8),
            .member = (size_t)(member - r->members)};
        if (m.stripe[i].physical % r->sector || m.stripe[i].physical > member->bytes ||
            stripe_span > member->bytes - m.stripe[i].physical) {
            release(r, m.stripe);
            return IFS_FS_CORRUPT;
        }
    }
    for (unsigned a = 0; a < m.stripes; ++a)
        for (unsigned b = a + 1; b < m.stripes; ++b) {
            if (m.stripe[a].device == m.stripe[b].device &&
                m.stripe[a].physical < m.stripe[b].physical + stripe_span &&
                m.stripe[b].physical < m.stripe[a].physical + stripe_span) {
                release(r, m.stripe);
                return IFS_FS_CORRUPT;
            }
            if (profile != UINT64_C(0x20) &&
                m.stripe[a].device == m.stripe[b].device) {
                release(r, m.stripe);
                return IFS_FS_CORRUPT;
            }
        }
    for (size_t i = 0; i < r->mappings; ++i) {
        const Mapping *old = &r->map[i];
        const uint64_t old_span = mapping_stripe_span(old);
        bool same = old->logical == m.logical && old->length == m.length &&
            old->stripe_length == m.stripe_length && old->flags == m.flags &&
            old->stripes == m.stripes && old->sub_stripes == m.sub_stripes;
        for (unsigned a = 0; same && a < m.stripes; ++a)
            same = old->stripe[a].device == m.stripe[a].device &&
                old->stripe[a].physical == m.stripe[a].physical;
        if (same) {
            release(r, m.stripe);
            return IFS_FS_OK;
        }
        if (m.logical < old->logical + old->length && old->logical < m.logical + m.length) {
            release(r, m.stripe);
            return IFS_FS_CORRUPT;
        }
        for (unsigned a = 0; a < m.stripes; ++a)
            for (unsigned b = 0; b < old->stripes; ++b)
                if (m.stripe[a].device == old->stripe[b].device &&
                    m.stripe[a].physical < old->stripe[b].physical + old_span &&
                    old->stripe[b].physical < m.stripe[a].physical + stripe_span) {
                    release(r, m.stripe);
                    return IFS_FS_CORRUPT;
                }
    }
    if (r->mappings == r->capacity) {
        size_t count = r->capacity ? r->capacity * 2 : 16;
        if (count < r->capacity || count > SIZE_MAX / sizeof(m)) {
            release(r, m.stripe);
            return IFS_FS_NO_MEMORY;
        }
        Mapping *next = allocate(r, count * sizeof(m));
        if (!next) {
            release(r, m.stripe);
            return IFS_FS_NO_MEMORY;
        }
        if (r->map)
            memcpy(next, r->map, r->mappings * sizeof(m));
        release(r, r->map);
        r->map = next;
        r->capacity = count;
    }
    r->map[r->mappings++] = m;
    return IFS_FS_OK;
}

static int add_device(BtrfsReader *r, Key key, const uint8_t *p, uint32_t size, void *unused)
{
    (void)unused;
    if (key.id != 1u || key.type != DEV_ITEM || size != 98u ||
        key.offset != le64(p) || !key.offset || !le64(p + 8) ||
        le64(p + 16) > le64(p + 8) || memcmp(p + 82, r->metadata_uuid, 16))
        return IFS_FS_CORRUPT;
    Member *member = NULL;
    int rc = find_member(r, key.offset, p + 66, &member);
    if (rc != IFS_FS_OK)
        return rc;
    if (member->bytes != le64(p + 8))
        return IFS_FS_CORRUPT;
    member->allocated = le64(p + 16);
    return IFS_FS_OK;
}
/* Mirrored profiles protect complete Btrfs tree blocks, not just raw reads.
 * Validate a candidate's checksum, identity, keys, and complete slot table
 * before accepting it; only then can the alternate physical replica be used.
 * Never fall back to an unrelated chunk or an unchecked metadata copy. */
static int physical_copy(BtrfsReader *r, uint64_t at, uint32_t size, uint64_t kind,
                         unsigned copy, IfsFsHostRuntimeV2 **host, uint64_t *physical,
                         uint32_t *contiguous)
{
    for (size_t i = 0; i < r->mappings; ++i) {
        const Mapping *m = &r->map[i];
        if (at < m->logical || at - m->logical >= m->length)
            continue;
        const uint64_t delta = at - m->logical;
        if (!(m->flags & kind) || size > m->length - delta)
            return IFS_FS_CORRUPT;
        const uint64_t profile = mapping_profile(m);
        unsigned stripe = copy;
        uint64_t physical_delta = delta;
        uint64_t available = m->length - delta;
        if (profile == UINT64_C(0x08) || profile == UINT64_C(0x40) ||
            profile == UINT64_C(0x80) || profile == UINT64_C(0x100)) {
            const unsigned data = mapping_data_stripes(m);
            const unsigned copies = profile == UINT64_C(0x40) ? 2u : 1u;
            if (!data || copy >= copies)
                return IFS_FS_NOT_FOUND;
            const uint64_t stripe_number = delta / m->stripe_length;
            const uint64_t inside = delta % m->stripe_length;
            const uint64_t full = stripe_number / data;
            const unsigned base = (unsigned)(stripe_number % data) * copies;
            stripe = (profile == UINT64_C(0x80) || profile == UINT64_C(0x100)) ?
                (unsigned)((full + base) % m->stripes) : base + copy;
            physical_delta = full * m->stripe_length + inside;
            available = m->stripe_length - inside;
            if (available > m->length - delta)
                available = m->length - delta;
        } else if (copy >= m->stripes) {
            return IFS_FS_NOT_FOUND;
        }
        if (contiguous)
            *contiguous = available > UINT32_MAX ? UINT32_MAX : (uint32_t)available;
        if (size > available)
            return IFS_FS_NO_SPACE;
        if (stripe >= m->stripes || m->stripe[stripe].member >= r->member_count)
            return IFS_FS_CORRUPT;
        *host = &r->members[m->stripe[stripe].member].host;
        *physical = m->stripe[stripe].physical + physical_delta;
        return IFS_FS_OK;
    }
    return IFS_FS_CORRUPT;
}
static const Stripe *mapping_member(const Mapping *mapping, uint64_t device)
{
    for (unsigned i = 0; i < mapping->stripes; ++i)
        if (mapping->stripe[i].device == device)
            return &mapping->stripe[i];
    return NULL;
}
static const Mapping *mapping_at(const BtrfsReader *r,uint64_t logical,uint32_t bytes)
{
    for(size_t i=0;i<r->mappings;++i) {
        const Mapping *mapping=&r->map[i];
        if(logical>=mapping->logical && logical-mapping->logical<mapping->length &&
           bytes<=mapping->length-(logical-mapping->logical))return mapping;
    }
    return NULL;
}

static uint8_t raid6_multiply(uint8_t left,uint8_t right)
{
    uint8_t result=0u;
    while(right) {
        if(right&1u)result^=left;
        left=(uint8_t)((left<<1)^((left&0x80u)?0x1du:0u));
        right>>=1;
    }
    return result;
}
static uint8_t raid6_power(uint8_t value,unsigned power)
{
    uint8_t result=1u;
    while(power) {
        if(power&1u)result=raid6_multiply(result,value);
        value=raid6_multiply(value,value);power>>=1;
    }
    return result;
}
static uint8_t raid6_divide(uint8_t value,uint8_t divisor)
{
    return divisor?raid6_multiply(value,raid6_power(divisor,254u)):0u;
}

static int parity_recover(BtrfsReader *r,const Mapping *mapping,uint64_t logical,
                          uint8_t *out,uint32_t bytes,bool q_only)
{
    const uint64_t profile=mapping_profile(mapping);
    const unsigned parity=profile==UINT64_C(0x100)?2u:1u;
    const unsigned data=mapping->stripes-parity;
    const uint64_t delta=logical-mapping->logical;
    const uint64_t stripe_number=delta/mapping->stripe_length;
    const uint64_t full=stripe_number/data;
    const uint64_t inside=delta%mapping->stripe_length;
    const unsigned target=(unsigned)(stripe_number%data);
    size_t allocation=(size_t)bytes*3u;
    if(!data || bytes>mapping->stripe_length-inside ||
       (bytes && allocation/3u!=bytes))
        return IFS_FS_CORRUPT;
    uint8_t *memory=allocate(r,allocation);
    if(!memory)return IFS_FS_NO_MEMORY;
    uint8_t *scratch=memory,*p=memory+bytes,*q=p+bytes;
    bool have_p=false,have_q=false;
    const unsigned p_index=(unsigned)((full+data)%mapping->stripes);
    const unsigned q_index=(p_index+1u)%mapping->stripes;
    uint64_t physical_delta=full*mapping->stripe_length+inside;
    int rc=IFS_FS_OK;
    if(!q_only) {
        rc=ifs_fs_host_read_bytes_v2(
            &r->members[mapping->stripe[p_index].member].host,
            mapping->stripe[p_index].physical+physical_delta,p,bytes);
        if(rc==IFS_FS_OK)have_p=true;
        else if(rc!=IFS_FS_IO_ERROR){release(r,memory);return rc;}
    }
    if(parity==2u) {
        rc=ifs_fs_host_read_bytes_v2(
            &r->members[mapping->stripe[q_index].member].host,
            mapping->stripe[q_index].physical+physical_delta,q,bytes);
        if(rc==IFS_FS_OK)have_q=true;
        else if(rc!=IFS_FS_IO_ERROR){release(r,memory);return rc;}
    }
    int missing=-1;
    for(unsigned data_index=0;data_index<data;++data_index) {
        if(data_index==target)continue;
        unsigned stripe=(unsigned)((full+data_index)%mapping->stripes);
        rc=ifs_fs_host_read_bytes_v2(&r->members[mapping->stripe[stripe].member].host,
            mapping->stripe[stripe].physical+physical_delta,scratch,bytes);
        if(rc==IFS_FS_IO_ERROR) {
            if(missing>=0){release(r,memory);return rc;}
            missing=(int)data_index;continue;
        }
        if(rc!=IFS_FS_OK){release(r,memory);return rc;}
        uint8_t coefficient=raid6_power(2u,data-1u-data_index);
        for(uint32_t byte=0;byte<bytes;++byte) {
            if(have_p)p[byte]^=scratch[byte];
            if(have_q)q[byte]^=raid6_multiply(scratch[byte],coefficient);
        }
    }
    const uint8_t target_coefficient=raid6_power(2u,data-1u-target);
    if(missing<0 && have_p)memcpy(out,p,bytes);
    else if(missing<0 && have_q)
        for(uint32_t byte=0;byte<bytes;++byte)
            out[byte]=raid6_divide(q[byte],target_coefficient);
    else if(missing>=0 && have_p && have_q) {
        uint8_t other_coefficient=raid6_power(2u,data-1u-(unsigned)missing);
        uint8_t divisor=target_coefficient^other_coefficient;
        if(!divisor){release(r,memory);return IFS_FS_CORRUPT;}
        for(uint32_t byte=0;byte<bytes;++byte)
            out[byte]=raid6_divide(q[byte]^raid6_multiply(p[byte],other_coefficient),
                                   divisor);
    } else {release(r,memory);return IFS_FS_IO_ERROR;}
    release(r,memory);return IFS_FS_OK;
}
static int logical_read_copy(BtrfsReader *r, uint64_t at, void *out,
                             uint32_t size, uint64_t kind, unsigned copy)
{
    uint8_t *destination = out;
    uint32_t remaining = size;
    while (remaining) {
        const Mapping *mapping=mapping_at(r,at,remaining);
        if(!mapping || !(mapping->flags&kind))return IFS_FS_CORRUPT;
        uint64_t profile=mapping_profile(mapping);
        if((profile==UINT64_C(0x80) || profile==UINT64_C(0x100)) && copy) {
            if(copy>(profile==UINT64_C(0x100)?2u:1u))return IFS_FS_NOT_FOUND;
            uint64_t inside=(at-mapping->logical)%mapping->stripe_length;
            uint32_t amount=remaining;
            if(amount>mapping->stripe_length-inside)
                amount=(uint32_t)(mapping->stripe_length-inside);
            int rc=parity_recover(r,mapping,at,destination,amount,copy==2u);
            if(rc!=IFS_FS_OK)return rc;
            at+=amount;destination+=amount;remaining-=amount;continue;
        }
        IfsFsHostRuntimeV2 *host;
        uint64_t physical;
        uint32_t contiguous = 0u;
        int rc = physical_copy(r, at, remaining, kind, copy, &host, &physical, &contiguous);
        uint32_t amount = remaining;
        if (rc == IFS_FS_NO_SPACE) {
            amount = contiguous;
            rc = amount ? physical_copy(r, at, amount, kind, copy, &host, &physical, NULL) : rc;
        }
        if (rc != IFS_FS_OK)
            return rc;
        rc = ifs_fs_host_read_bytes_v2(host, physical, destination, amount);
        if (rc != IFS_FS_OK)
            return rc;
        at += amount;
        destination += amount;
        remaining -= amount;
    }
    return IFS_FS_OK;
}
static int read_verified_sector(BtrfsReader *r, uint64_t at, uint8_t *out,
                                const uint8_t *checksum)
{
    int failure = IFS_FS_CORRUPT;
    for (unsigned replica = 0;; ++replica) {
        int rc = logical_read_copy(r, at, out, r->sector, 1, replica);
        if (rc == IFS_FS_NOT_FOUND)
            break;
        if (rc == IFS_FS_OK) {
            if (btrfs_digest_matches(r->checksum_type, checksum, out, r->sector))
                return IFS_FS_OK;
            failure = IFS_FS_CORRUPT;
        } else if (rc == IFS_FS_IO_ERROR) {
            failure = rc;
        } else {
            return rc;
        }
    }
    return failure;
}

/* Reject damaged metadata before traversing any key or returning a pointer.
 * The same full verification is required independently for every mirror. */
static bool filesystem_tree_owner(uint64_t owner)
{
    return owner == 5 || (owner >= 256 && owner <= UINT64_MAX - 255);
}

static int node_valid(BtrfsReader *r, Tree t, const Key *first,
                      const Key *limit, const uint8_t *b, uint32_t *count)
{
    const uint32_t n = le32(b + 96);
    const uint32_t stride = t.level ? NODE_SLOT : LEAF_SLOT;
    /* Snapshot children keep the owning subvolume of their last CoW. Their
     * parent pointer still pins the exact address, key range and generation. */
    const uint64_t owner = le64(b + 88);
    const bool shared_owner = filesystem_tree_owner(t.owner) && filesystem_tree_owner(owner);
    if (!btrfs_digest_matches(r->checksum_type, b, b + 32, r->node - 32) || memcmp(b + 32, r->metadata_uuid, 16) ||
        le64(b + 48) != t.logical || le64(b + 80) != t.generation ||
        (owner != t.owner && !shared_owner) || b[100] != t.level ||
        n > (r->node - TREE_HEADER) / stride ||
        (!n && (t.level || first)))
        return IFS_FS_CORRUPT;
    uint32_t end = r->node - TREE_HEADER;
    Key prev = {0};
    for (uint32_t i = 0; i < n; ++i) {
        const uint8_t *slot = b + TREE_HEADER + i * stride;
        const Key k = disk_key(slot);
        if ((!i && first && order(k, *first)) ||
            (i && order(prev, k) >= 0) ||
            (limit && order(k, *limit) >= 0))
            return IFS_FS_CORRUPT;
        if (!t.level) {
            const uint32_t off = le32(slot + 17);
            const uint32_t size = le32(slot + 21);
            if (off < n * stride || off > end || size != end - off)
                return IFS_FS_CORRUPT;
            end = off;
        }
        prev = k;
    }
    *count = n;
    return IFS_FS_OK;
}
static int load_node(BtrfsReader *r, Tree t, const Key *first,
                     const Key *limit, uint8_t **out, uint32_t *count)
{
    if (!t.logical || t.logical % r->sector || t.level > 8 ||
        !t.generation || t.generation > r->generation)
        return IFS_FS_CORRUPT;
    uint8_t *b = allocate(r, r->node);
    if (!b)
        return IFS_FS_NO_MEMORY;
    int last = IFS_FS_CORRUPT;
    for (unsigned copy = 0u;; ++copy) {
        int rc = logical_read_copy(r, t.logical, b, r->node,
                                   t.owner == 3 ? 2u : 4u, copy);
        if (rc == IFS_FS_NOT_FOUND)
            break; /* SINGLE metadata has no second physical copy. */
        if (rc == IFS_FS_OK) {
            rc = node_valid(r, t, first, limit, b, count);
            if (rc == IFS_FS_OK) {
                *out = b;
                return IFS_FS_OK;
            }
        }
        last = rc;
    }
    release(r, b);
    return last;
}
/* floor selects the last key <= high (checksum items cover ranges); otherwise
 * visit every record in the closed interval [low, high], in disk-key order. */
static int walk_located(BtrfsReader *r, Tree t, const Key *first, const Key *limit, Key low, Key high,
                bool floor, Visitor visit, void *context, uint64_t *item_at)
{
    uint8_t *b = NULL;
    uint32_t n = 0;
    int rc = load_node(r, t, first, limit, &b, &n);
    if (rc != IFS_FS_OK)
        return rc;
    uint32_t stride = t.level ? NODE_SLOT : LEAF_SLOT;
    for (uint32_t i = 0; i < n && rc == IFS_FS_OK; ++i) {
        const uint8_t *s = b + TREE_HEADER + i * stride;
        Key key = disk_key(s), next;
        const Key *upper = limit;
        if (i + 1 < n) {
            next = disk_key(s + stride);
            upper = &next;
        }
        if (order(key, high) > 0)
            break;
        if (floor && upper && order(*upper, high) <= 0)
            continue;
        if (t.level) {
            if (!floor && upper && order(*upper, low) <= 0)
                continue;
            Tree child = {le64(s + 17), le64(s + 25), t.owner, t.level - 1};
            if (child.generation > t.generation) {
                rc = IFS_FS_CORRUPT;
                break;
            }
            rc = walk_located(r, child, &key, upper, low, high, floor, visit, context, item_at);
        } else if (order(key, low) >= 0) {
            if (item_at) {
                const uint64_t offset = TREE_HEADER + le32(s + 17);
                if (offset > UINT64_MAX - t.logical) { rc = IFS_FS_CORRUPT; break; }
                *item_at = t.logical + offset;
            }
            rc = visit(r, key, b + TREE_HEADER + le32(s + 17), le32(s + 21), context);
        }
    }
    release(r, b);
    return rc;
}
static int walk(BtrfsReader *r, Tree t, const Key *first, const Key *limit, Key low, Key high,
                bool floor, Visitor visit, void *context)
{
    return walk_located(r,t,first,limit,low,high,floor,visit,context,NULL);
}
static int range(BtrfsReader *r, Tree t, uint64_t id, uint8_t type, Visitor visit, void *context)
{
    return walk(r, t, NULL, NULL, (Key){id, type, 0}, (Key){id, type, UINT64_MAX}, false, visit,
                context);
}
typedef struct {
    Tree tree;
    uint64_t directory;
} Root;
static int read_root(BtrfsReader *r, Key k, const uint8_t *p, uint32_t size, void *ctx)
{
    (void)r;
    if (size < 239)
        return IFS_FS_CORRUPT;
    Root *out = ctx;
    out->tree = (Tree){le64(p + 176), le64(p + 160), k.id, p[238]};
    out->directory = le64(p + 168);
    return STOP;
}
static int lookup_root(BtrfsReader *r, uint64_t id, Root *out)
{
    int rc = walk(r, r->roots, NULL, NULL, (Key){id, ROOT_ITEM, 0},
                  (Key){id, ROOT_ITEM, UINT64_MAX}, true, read_root, out);
    return rc == STOP ? IFS_FS_OK : rc == IFS_FS_OK ? IFS_FS_CORRUPT : rc;
}

typedef struct {
    uint64_t size, flags;
    uint32_t mode, uid, gid;
    int64_t atime,ctime,mtime,otime;
} Inode;
static int inode_time(const uint8_t *p,int64_t *out)
{
    const int64_t second=(int64_t)le64(p);const uint32_t nanosecond=le32(p+8);
    const int64_t scale=INT64_C(1000000000);
    if(second==INT64_MIN/scale-1 && nanosecond<1000000000u) {
        int64_t threshold=scale+INT64_MIN%scale;
        if(nanosecond<threshold)return IFS_FS_CORRUPT;
        *out=INT64_MIN+((int64_t)nanosecond-threshold);
        return IFS_FS_OK;
    }
    if(nanosecond>=1000000000u || second>INT64_MAX/scale ||
       second<INT64_MIN/scale)return IFS_FS_CORRUPT;
    int64_t value=second*scale;
    if(value>INT64_MAX-(int64_t)nanosecond)return IFS_FS_CORRUPT;
    *out=value+(int64_t)nanosecond;return IFS_FS_OK;
}
static int read_inode(BtrfsReader *r, Key k, const uint8_t *p, uint32_t size, void *ctx)
{
    (void)r;
    (void)k;
    if (size != 160)
        return IFS_FS_CORRUPT;
    Inode *out=ctx;
    *out=(Inode){.size=le64(p + 16), .flags=le64(p + 64),
        .mode=le32(p + 52), .uid=le32(p + 44), .gid=le32(p + 48)};
    if(inode_time(p+112,&out->atime)!=IFS_FS_OK ||
       inode_time(p+124,&out->ctime)!=IFS_FS_OK ||
       inode_time(p+136,&out->mtime)!=IFS_FS_OK ||
       inode_time(p+148,&out->otime)!=IFS_FS_OK)return IFS_FS_CORRUPT;
    return STOP;
}
static int inode(BtrfsReader *r, Tree tree, uint64_t id, Inode *out)
{
    Key k = {id, INODE_ITEM, 0};
    int rc = walk(r, tree, NULL, NULL, k, k, false, read_inode, out);
    return rc == STOP ? IFS_FS_OK : rc == IFS_FS_OK ? IFS_FS_CORRUPT : rc;
}

typedef struct {
    const char *match;
    uint32_t length, skip;
    unsigned found; /* match-key uniqueness across every DIR_INDEX item */
    char name[256];
    Key location;
    uint64_t sequence;
    uint8_t type;
} DirectorySearch;
static int dir_item(BtrfsReader *r, Key key, const uint8_t *p, uint32_t size, void *ctx)
{
    (void)r;
    DirectorySearch *find = ctx;
    while (size) {
        if (size < 30)
            return IFS_FS_CORRUPT;
        uint32_t data = le16(p + 25), n = le16(p + 27);
        if (!n || n > 255 || data || n > size - 30 || memchr(p + 30, 0, n) ||
            memchr(p + 30, '/', n))
            return IFS_FS_CORRUPT;
        if (key.type == DIR_ITEM && btrfs_name_hash(p + 30, n) != key.offset)
            return IFS_FS_CORRUPT;
        if (key.type == DIR_INDEX && size != 30 + n)
            return IFS_FS_CORRUPT;
        bool match =
            find->match ? n == find->length && !memcmp(p + 30, find->match, n) : find->skip == 0;
        if (match) {
            /* Btrfs DIR_INDEX offsets are distinct, but a malformed tree
             * can still name the same file twice. A pathname must resolve
             * uniquely; scan every item instead of accepting the first. */
            if (find->match && find->found)
                return IFS_FS_CORRUPT;
            find->location = disk_key(p);
            if ((find->location.type != INODE_ITEM && find->location.type != ROOT_ITEM) ||
                !find->location.id)
                return IFS_FS_CORRUPT;
            find->type = p[29];
            find->sequence = key.offset;
            memcpy(find->name, p + 30, n);
            find->name[n] = 0;
            find->length = n;
            find->found = 1u;
            if (!find->match)
                return STOP; /* indexed enumeration only needs one item */
        }
        if (!find->match)
            --find->skip;
        p += 30 + n;
        size -= 30 + n;
    }
    return IFS_FS_OK;
}
typedef struct {
    Tree tree;
    uint64_t id;
    Inode inode;
    bool subvolume_stub;
} File;
typedef struct {
    uint64_t directory;
    const DirectorySearch *entry;
} SubvolumeLink;

static int match_subvolume_link(BtrfsReader *r, Key key, const uint8_t *p,
                                uint32_t size, void *context)
{
    (void)r;
    (void)key;
    const SubvolumeLink *link = context;
    const DirectorySearch *entry = link->entry;
    if (size < 18 || size - 18 != le16(p + 16))
        return IFS_FS_CORRUPT;
    if (le64(p) != link->directory || le64(p + 8) != entry->sequence ||
        size - 18 != entry->length || memcmp(p + 18, entry->name, entry->length))
        return IFS_FS_CORRUPT;
    return STOP;
}

static int follow(BtrfsReader *r, File *f, const DirectorySearch *d)
{
    if (d->location.type == ROOT_ITEM) {
        if (d->location.id < 256 || d->location.id > UINT64_MAX - 255 ||
            d->type != 2 || d->location.id == f->tree.owner)
            return IFS_FS_CORRUPT;
        /* Snapshots can retain a directory item for a subvolume which was
         * never linked into that snapshot. Only cross a live parent link. */
        Key key = {d->location.id, ROOT_BACKREF, f->tree.owner};
        SubvolumeLink link = {f->id, d};
        int rc = walk(r, r->roots, NULL, NULL, key, key, false, match_subvolume_link, &link);
        if (rc == IFS_FS_OK) {
            /* Snapshots are nonrecursive. The orphaned child name denotes
             * an empty directory with no inode or xattrs of its own. */
            f->inode = (Inode){.mode = 0040755u, .uid = f->inode.uid,
                               .gid = f->inode.gid, .atime = f->inode.atime};
            f->subvolume_stub = true;
            return IFS_FS_OK;
        }
        if (rc != STOP)
            return rc;
        Root root;
        rc = lookup_root(r, d->location.id, &root);
        if (rc != IFS_FS_OK)
            return rc;
        if (root.directory != 256)
            return IFS_FS_CORRUPT;
        f->tree = root.tree;
        f->id = root.directory;
    } else {
        if (d->location.offset || d->location.id < 256)
            return IFS_FS_CORRUPT;
        f->id = d->location.id;
    }
    int rc = inode(r, f->tree, f->id, &f->inode);
    if (rc != IFS_FS_OK)
        return rc;
    uint32_t mode = f->inode.mode & 0170000u;
    static const uint32_t types[] = {0,       0100000, 0040000, 0020000,
                                     0060000, 0010000, 0140000, 0120000};
    if (d->type >= sizeof(types) / sizeof(types[0]) || (d->type && types[d->type] != mode))
        return IFS_FS_CORRUPT;
    return IFS_FS_OK;
}
static int resolve(BtrfsReader *r, const char *path, File *f, const char **name, size_t *length)
{
    if (!path || path[0] != '/')
        return IFS_FS_INVALID;
    f->subvolume_stub = false;
    f->tree = r->files;
    f->id = r->root_inode;
    int rc = inode(r, f->tree, f->id, &f->inode);
    if (rc != IFS_FS_OK)
        return rc;
    *name = "/";
    *length = 1;
    if (!*++path)
        return IFS_FS_OK;
    for (;;) {
        const char *start = path;
        while (*path && *path != '/' && (size_t)(path - start) < 256)
            ++path;
        size_t n = (size_t)(path - start);
        if (!n || n > 255 || (n == 1 && start[0] == '.') || (n == 2 && !memcmp(start, "..", 2)))
            return IFS_FS_INVALID;
        if (f->subvolume_stub || (f->inode.mode & 0170000u) != 0040000u)
            return IFS_FS_NOT_FOUND;
        DirectorySearch d = {.match = start, .length = (uint32_t)n};
        rc = range(r, f->tree, f->id, DIR_INDEX, dir_item, &d);
        if (rc != IFS_FS_OK)
            return rc;
        if (!d.found)
            return IFS_FS_NOT_FOUND;
        rc = follow(r, f, &d);
        if (rc != IFS_FS_OK)
            return rc;
        *name = start;
        *length = n;
        if (!*path)
            return IFS_FS_OK;
        ++path;
    }
}

/* Follow symlinks in parent components while leaving the final directory
 * entry untouched for stat, metadata, xattr, readlink and namespace calls. */
static int resolve_followed_directory(BtrfsReader *r,const char *path,File *out)
{
    char *canonical=NULL;uint64_t size=0;
    int rc=btrfs_reader_open_path(r,path,false,true,&canonical,&size);
    if(rc==IFS_FS_OK) {
        const char *name;size_t bytes;
        rc=resolve(r,canonical,out,&name,&bytes);
    }
    release(r,canonical);
    return rc;
}
static int resolve_followed_entry(BtrfsReader *r,const char *path,File *out)
{
    if(!path || *path!='/')return IFS_FS_INVALID;
    if(!path[1])return resolve_followed_directory(r,path,out);
    const char *base=path;
    for(const char *p=path;*p;++p)if(*p=='/')base=p+1;
    size_t length=strlen(base),prefix=(size_t)(base-path);
    if(!length || length>255 || (length==1 && *base=='.') ||
       (length==2 && !memcmp(base,"..",2)))return IFS_FS_INVALID;
    char *parent=allocate(r,prefix+1);
    if(!parent)return IFS_FS_NO_MEMORY;
    memcpy(parent,path,prefix);parent[prefix==1?1:prefix-1]=0;
    File dir;
    int rc=resolve_followed_directory(r,parent,&dir);
    release(r,parent);
    if(rc!=IFS_FS_OK)return rc;
    DirectorySearch entry={.match=base,.length=(uint32_t)length};
    rc=range(r,dir.tree,dir.id,DIR_INDEX,dir_item,&entry);
    if(rc!=IFS_FS_OK || !entry.found)return rc==IFS_FS_OK?IFS_FS_NOT_FOUND:rc;
    *out=dir;
    return follow(r,out,&entry);
}
static int resolve_open_target(BtrfsReader *r,const char *path,bool directory,File *out)
{
    char *canonical=NULL;uint64_t size=0;
    int rc=btrfs_reader_open_path(r,path,false,directory,&canonical,&size);
    if(rc==IFS_FS_OK) {
        const char *name;size_t bytes;
        rc=resolve(r,canonical,out,&name,&bytes);
    }
    release(r,canonical);
    return rc;
}
static int resolve_followed_target(BtrfsReader *r,const char *path,File *out)
{
    int rc=resolve_followed_entry(r,path,out);
    if(rc!=IFS_FS_OK || (out->inode.mode&0170000u)!=0120000u)return rc;
    rc=resolve_open_target(r,path,false,out);
    return rc==IFS_FS_UNSUPPORTED?resolve_open_target(r,path,true,out):rc;
}
static int entry(const File *f, const char *name, size_t n, IfsFsEntryV2 *out)
{
    if (!out || out->structure_bytes < sizeof(*out) || !out->name)
        return IFS_FS_INVALID;
    if (out->name_capacity <= n)
        return IFS_FS_NO_SPACE;
    uint32_t type;
    switch (f->inode.mode & 0170000u) {
    case 0040000:
        type = IFS_FS_ENTRY_DIRECTORY;
        break;
    case 0100000:
        type = IFS_FS_ENTRY_FILE;
        break;
    case 0120000:
        type = IFS_FS_ENTRY_LINK;
        break;
    default:
        return IFS_FS_UNSUPPORTED;
    }
    memcpy(out->name, name, n);
    out->name[n] = 0;
    out->name_bytes = (uint32_t)n;
    out->size_bytes = f->inode.size;
    /* The Common V2 entry field carries the same native attribute word as
     * metadata.get.  Current Btrfs inode flags are all defined in 32 bits. */
    if(f->inode.flags>UINT32_MAX)return IFS_FS_UNSUPPORTED;
    out->attributes = (uint32_t)f->inode.flags;
    out->type = type;
    return IFS_FS_OK;
}
/* Return native inode ownership and permissions from the same verified
 * namespace traversal used by stat. No synthetic modes, no mutation. */
/* The label is immutable for the lifetime of this read-only session. */
int btrfs_reader_label(const BtrfsReader *r,char *out,uint32_t capacity,uint32_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0u;
    if(!r || !out || !capacity)return IFS_FS_INVALID;
    uint32_t n=0u;
    while(n<sizeof(r->label) && r->label[n])++n;
    if(n>=capacity)return IFS_FS_NO_SPACE;
    memcpy(out,r->label,n);
    out[n]=0;*bytes=n;
    return IFS_FS_OK;
}
/* A completed metadata-UUID change updates the public FSID while retaining
 * the previous identity in every tree header and device item. */
static const uint8_t *metadata_identity(const uint8_t *super)
{
    return (le64(super + 188) & (UINT64_C(1) << 10)) ? super + 571 : super + 32;
}
static bool mounted_super(const BtrfsReader *r, const uint8_t *super, uint64_t at)
{
    return !memcmp(super + 64, "_BHRfS_M", 8) && le64(super + 48) == at &&
           le16(super + 196) == r->checksum_type && le64(super + 72) == r->generation &&
           !(le64(super + 56) & ~UINT64_C(1)) &&
           !memcmp(super + 32, r->fsid, 16) &&
           !memcmp(metadata_identity(super), r->metadata_uuid, 16) &&
           !memcmp(super + 267, r->device_uuid, 16) &&
           !memcmp(super + 283, r->metadata_uuid, 16) &&
           btrfs_digest_matches(r->checksum_type, super, super + 32, 4096 - 32);
}
static bool mounted_member_super(const BtrfsReader *r, const Member *member,
                                 const uint8_t *super, uint64_t at)
{
    return !memcmp(super + 64, "_BHRfS_M", 8) && le64(super + 48) == at &&
           le16(super + 196) == r->checksum_type && le64(super + 72) == r->generation &&
           !(le64(super + 56) & ~UINT64_C(1)) &&
           !memcmp(super + 32, r->fsid, 16) &&
           !memcmp(metadata_identity(super), r->metadata_uuid, 16) &&
           le64(super + 80) == r->roots.logical && le64(super + 112) == r->total &&
           le64(super + 120) == r->used && le64(super + 136) == r->expected_members &&
           le32(super + 144) == r->sector && le32(super + 148) == r->node &&
           le64(super + 201) == member->device && le64(super + 209) == member->bytes &&
           le64(super + 217) == member->allocated &&
           !memcmp(super + 267, member->uuid, 16) &&
           !memcmp(super + 283, r->metadata_uuid, 16) &&
           btrfs_digest_matches(r->checksum_type, super, super + 32, 4096 - 32);
}
static int read_member_super(BtrfsReader *r, const Member *member, uint8_t *out)
{
    const uint64_t mirrors[]={UINT64_C(65536),UINT64_C(64)*1024u*1024u,
        UINT64_C(256)*1024u*1024u*1024u};
    int failure=IFS_FS_CORRUPT;
    for(unsigned i=0u;i<3u;++i) {
        uint64_t at=mirrors[i];
        if(at>member->bytes || 4096u>member->bytes-at)continue;
        int rc=ifs_fs_host_read_bytes_v2(&member->host,at,out,4096u);
        if(rc!=IFS_FS_OK){failure=rc;continue;}
        if(mounted_member_super(r,member,out,at))return IFS_FS_OK;
    }
    return failure;
}
/* Publishing the primary last keeps it authoritative among equal-generation
 * mirrors. A label edit must preserve the generation of the unchanged root
 * tree: mount checks its block header against this exact superblock field. */
int btrfs_reader_set_label(BtrfsReader *r,const char *label)
{
    if(!r || !label)return IFS_FS_INVALID;
    uint32_t length=0u;while(length<=256u && label[length])++length;
    if(length>255u)return IFS_FS_INVALID;
    for(size_t member=0;member<r->member_count;++member) {
        IfsFsHostRuntimeV2 *host=&r->members[member].host;
        if((host->capabilities&IFS_FS_HOST_READ_ONLY) ||
           !(host->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
           !(host->capabilities&IFS_FS_HOST_DURABLE) ||
           !host->write_at || !host->flush)return IFS_FS_ACCESS;
    }
    uint64_t errors=0u;int rc=btrfs_reader_check_superblocks(r,&errors);
    if(rc!=IFS_FS_OK || errors)return rc==IFS_FS_OK?IFS_FS_CORRUPT:rc;
    uint8_t *source=allocate(r,4096u),*raw=allocate(r,4096u);
    if(!source || !raw){release(r,raw);release(r,source);return IFS_FS_NO_MEMORY;}
    const uint64_t mirrors[]={UINT64_C(65536),UINT64_C(64)*1024u*1024u,
        UINT64_C(256)*1024u*1024u*1024u};
    /* A failed write or flush can leave different labels in otherwise
     * valid mirrors. Fence the mounted view before the first write, just
     * as for root publication, until all mirror copies are durable. */
    rc=IFS_FS_CORRUPT;r->stale=true;
    for(size_t reverse_member=r->member_count;reverse_member;--reverse_member) {
        Member *member=&r->members[reverse_member-1u];
        rc=read_member_super(r,member,source);if(rc!=IFS_FS_OK)goto done;
        for(unsigned reverse=3u;reverse;--reverse) {
            uint64_t at=mirrors[reverse-1u];
            if(at>member->bytes || 4096u>member->bytes-at)continue;
            memcpy(raw,source,4096u);infiltratr_store_le64(raw+48,at);
            memset(raw+299,0,256u);memcpy(raw+299,label,length);
            btrfs_seal_super(r->checksum_type,raw);
            rc=ifs_fs_host_write_bytes_v2(&member->host,at,raw,4096u);
            if(rc!=IFS_FS_OK)goto done;
            if(member->host.flush(member->host.context)!=0){rc=IFS_FS_IO_ERROR;goto done;}
        }
    }
    memset(r->label,0,sizeof(r->label));memcpy(r->label,label,length);
    r->stale=false;
    rc=IFS_FS_OK;
done:
    release(r,raw);release(r,source);return rc;
}
int btrfs_reader_sync(BtrfsReader *r)
{
    if(!r)return IFS_FS_INVALID;
    for(size_t member=0;member<r->member_count;++member) {
        IfsFsHostRuntimeV2 *host=&r->members[member].host;
        if(host->capabilities&IFS_FS_HOST_READ_ONLY)continue;
        if(!(host->capabilities&IFS_FS_HOST_DURABLE) || !host->flush)
            return IFS_FS_ACCESS;
        if(host->flush(host->context))return IFS_FS_IO_ERROR;
    }
    return IFS_FS_OK;
}
/* Compare all in-range mirrors using the same source preference and
 * address-specific checksum as repair. A stale mirror can be individually
 * checksum-valid while describing an older committed root. */
int btrfs_reader_check_superblocks(BtrfsReader *r, uint64_t *errors)
{
    if (!r || !errors)
        return IFS_FS_INVALID;
    *errors = 0;
    const uint64_t mirrors[] = {UINT64_C(65536), UINT64_C(64) << 20, UINT64_C(256) << 30};
    uint8_t *raw = allocate(r, 4096), *source = allocate(r, 4096),
        *expected = allocate(r,4096);
    int rc = IFS_FS_NO_MEMORY;
    if (!raw || !source || !expected)
        goto done;
    rc=read_member_super(r,&r->members[0],source);
    if(rc!=IFS_FS_OK)goto done;
    for (size_t member_index=0;member_index<r->member_count;++member_index) {
        const Member *member=&r->members[member_index];
        rc=read_member_super(r,member,expected);
        if(rc!=IFS_FS_OK)goto done;
        uint8_t device_item[98];memcpy(device_item,expected+201,98);
        for (unsigned i = 0; i < 3; ++i) {
            uint64_t at = mirrors[i];
            if (at > member->bytes || 4096 > member->bytes - at)
                continue;
            if (r->host.cancelled && r->host.cancelled(r->host.context)) {
                rc = IFS_FS_BUSY;
                goto done;
            }
            rc = ifs_fs_host_read_bytes_v2(&member->host, at, raw, 4096);
            if (rc != IFS_FS_OK)
                goto done;
            memcpy(expected,source,4096);memcpy(expected+201,device_item,98);
            infiltratr_store_le64(expected + 48, at);
            btrfs_seal_super(r->checksum_type, expected);
            if (memcmp(raw, expected, 4096))
                ++*errors;
        }
    }
    rc = IFS_FS_OK;
done:
    release(r, expected);
    release(r, raw);
    release(r, source);
    return rc;
}
typedef struct {
    uint8_t *buffer;
    uint64_t errors;
    uint8_t *digests, *verified;
    uint64_t repairs;
    uint64_t first, end;
} Scrub;

/* Read each physical copy, including NODATASUM data for which I/O errors
 * are the only available signal. Check each physical sector once so a
 * failed primary copy cannot be hidden by ordinary read fallback. */
static int scrub_copies(BtrfsReader *r, Scrub *s, uint64_t at, bool metadata,
                        uint64_t generation, unsigned level, const uint8_t *digest)
{
    uint32_t length = metadata ? r->node : r->sector;
    uint64_t failed_at = 0;
    IfsFsHostRuntimeV2 *failed_host = NULL;
    unsigned failed = 0;
    bool have_source = false;
    for (unsigned copy = 0;; ++copy) {
        if (r->host.cancelled && r->host.cancelled(r->host.context))
            return IFS_FS_BUSY;
        IfsFsHostRuntimeV2 *host;
        uint64_t physical;
        int rc = physical_copy(r, at, length, metadata ? 6 : 1, copy, &host, &physical, NULL);
        if (rc == IFS_FS_NOT_FOUND)
            break;
        if (rc != IFS_FS_OK)
            return rc;
        rc = ifs_fs_host_read_bytes_v2(host, physical, s->buffer, length);
        if (rc == IFS_FS_OK && metadata) {
            uint32_t items;
            Tree tree = {at, generation, le64(s->buffer + 88), (uint8_t)level};
            rc = node_valid(r, tree, NULL, NULL, s->buffer, &items);
        } else if (rc == IFS_FS_OK && digest &&
                   !btrfs_digest_matches(r->checksum_type, digest, s->buffer, length)) {
            rc = IFS_FS_CORRUPT;
        }
        if (rc == IFS_FS_CORRUPT || rc == IFS_FS_IO_ERROR) {
            failed_at = physical;
            failed_host = host;
            ++failed;
        } else if (rc != IFS_FS_OK) {
            return rc;
        } else if (s->verified && (metadata || digest)) {
            memcpy(s->verified, s->buffer, length);
            have_source = true;
        }
    }
    if(failed && s->verified && !have_source) {
        for(unsigned recovery=1u;recovery<=2u && !have_source;++recovery) {
            int rc=logical_read_copy(r,at,s->verified,length,metadata?6u:1u,recovery);
            if(rc==IFS_FS_OK && metadata) {
                uint32_t items;Tree tree={at,generation,le64(s->verified+88),(uint8_t)level};
                rc=node_valid(r,tree,NULL,NULL,s->verified,&items);
            } else if(rc==IFS_FS_OK && digest &&
                      !btrfs_digest_matches(r->checksum_type,digest,s->verified,length))
                rc=IFS_FS_CORRUPT;
            if(rc==IFS_FS_OK)have_source=true;
            else if(rc==IFS_FS_NOT_FOUND)break;
            else if(rc!=IFS_FS_CORRUPT)return rc;
        }
    }
    s->errors += failed;
    if (!s->verified || !failed || !have_source)
        return IFS_FS_OK;
    /* Repair the failed stripe only. Its sibling must have passed the
     * committed checksum, including tree identity for metadata blocks. */
    const uint64_t mirrors[] = {65536, UINT64_C(64)<<20, UINT64_C(256)<<30};
    if (failed_at < (UINT64_C(1)<<20))
        return IFS_FS_CORRUPT;
    for (unsigned i=0; i<3; ++i)
        if (failed_at < mirrors[i]+65536 && mirrors[i] < failed_at+length)
            return IFS_FS_CORRUPT;
    if (!failed_host)
        return IFS_FS_CORRUPT;
    int rc = ifs_fs_host_write_bytes_v2(failed_host, failed_at, s->verified, length);
    if (rc != IFS_FS_OK)
        return rc;
    if (failed_host->flush(failed_host->context))
        return IFS_FS_IO_ERROR;
    rc = ifs_fs_host_read_bytes_v2(failed_host, failed_at, s->buffer, length);
    if (rc != IFS_FS_OK)
        return rc;
    if (memcmp(s->buffer, s->verified, length))
        return IFS_FS_IO_ERROR;
    ++s->repairs;
    return IFS_FS_OK;
}

static int scrub_checksum_item(BtrfsReader *r, Key k, const uint8_t *p, uint32_t size,
                               void *ctx)
{
    Scrub *s = ctx;
    unsigned width = btrfs_digest_size(r->checksum_type);
    if (!width || !size || size > r->node || size % width || k.offset % r->sector)
        return IFS_FS_CORRUPT;
    uint64_t span = (uint64_t)(size / width) * r->sector;
    if (span > UINT64_MAX - k.offset)
        return IFS_FS_CORRUPT;
    memcpy(s->digests, p, size);
    s->first = k.offset;
    s->end = k.offset + span;
    return STOP;
}
static int scrub_allocation(BtrfsReader *r, Key k, const uint8_t *p, uint32_t size, void *ctx)
{
    if (k.type != 168 && k.type != 169)
        return IFS_FS_OK;
    if (size < 24 || !le64(p) || !le64(p+8) || le64(p+8) > r->generation ||
        k.id % r->sector)
        return IFS_FS_CORRUPT;
    uint64_t flags = le64(p+16);
    if (flags & 2) {
        uint64_t level = k.offset;
        if (k.type == 168) {
            if (size < 42 || k.offset != r->node)
                return IFS_FS_CORRUPT;
            level = p[41];
        }
        if ((flags & 1) || level >= 8)
            return IFS_FS_CORRUPT;
        return scrub_copies(r, ctx, k.id, true, le64(p+8), (unsigned)level, NULL);
    }
    if (k.type != 168 || !(flags & 1) || !k.offset || k.offset % r->sector ||
        k.offset > UINT64_MAX - k.id)
        return IFS_FS_CORRUPT;
    for (uint64_t off = 0; off < k.offset; off += r->sector) {
        Scrub *s = ctx;
        uint64_t at = k.id + off;
        if (at < s->first || at >= s->end) {
            Key low = {UINT64_MAX - 9, EXTENT_CSUM, 0};
            Key high = {low.id, low.type, at};
            int rc = walk(r, r->checksums, NULL, NULL, low, high, true,
                          scrub_checksum_item, s);
            if (rc != STOP && rc != IFS_FS_OK)
                return rc;
        }
        const uint8_t *digest = NULL;
        if (at >= s->first && at < s->end)
            digest = s->digests + ((at - s->first) / r->sector) *
                                  btrfs_digest_size(r->checksum_type);
        int rc = scrub_copies(r, ctx, at, false, 0, 0, digest);
        if (rc != IFS_FS_OK)
            return rc;
    }
    return IFS_FS_OK;
}

static int scan_allocations(BtrfsReader *r, bool repair, uint64_t *count)
{
    int rc;
    Root allocations;
    rc = lookup_root(r, 2, &allocations);
    if (rc != IFS_FS_OK)
        return rc;
    Scrub scrub = {.buffer = allocate(r, (repair ? 3u : 2u) * r->node)};
    if (!scrub.buffer)
        return IFS_FS_NO_MEMORY;
    scrub.digests = scrub.buffer + r->node;
    if (repair) scrub.verified = scrub.digests + r->node;
    rc = walk(r, allocations.tree, NULL, NULL, (Key){0},
              (Key){UINT64_MAX, UINT8_MAX, UINT64_MAX}, false, scrub_allocation, &scrub);
    *count += repair ? scrub.repairs : scrub.errors;
    if (rc == IFS_FS_OK && repair && scrub.repairs != scrub.errors)
        rc = IFS_FS_CORRUPT;
    release(r, scrub.buffer);
    return rc;
}

static int scrub_parity(BtrfsReader *r,bool repair,uint64_t *count)
{
    size_t allocation=(size_t)r->sector*4u;
    if(r->sector && allocation/4u!=r->sector)return IFS_FS_NO_MEMORY;
    uint8_t *memory=allocate(r,allocation);
    if(!memory)return IFS_FS_NO_MEMORY;
    uint8_t *scratch=memory,*p=scratch+r->sector,*q=p+r->sector,*stored=q+r->sector;
    int rc=IFS_FS_OK;bool changed=false;
    for(size_t map=0;map<r->mappings && rc==IFS_FS_OK;++map) {
        const Mapping *mapping=&r->map[map];uint64_t profile=mapping_profile(mapping);
        if(profile!=UINT64_C(0x80) && profile!=UINT64_C(0x100))continue;
        unsigned parity=profile==UINT64_C(0x100)?2u:1u;
        unsigned data=mapping->stripes-parity;
        uint64_t full_count=mapping_stripe_span(mapping)/mapping->stripe_length;
        for(uint64_t full=0;full<full_count && rc==IFS_FS_OK;++full)
            for(uint64_t inside=0;inside<mapping->stripe_length;inside+=r->sector) {
                if(r->host.cancelled && r->host.cancelled(r->host.context))
                    {rc=IFS_FS_BUSY;break;}
                memset(p,0,r->sector);memset(q,0,r->sector);
                uint64_t physical_delta=full*mapping->stripe_length+inside;
                for(unsigned data_index=0;data_index<data;++data_index) {
                    unsigned stripe=(unsigned)((full+data_index)%mapping->stripes);
                    rc=ifs_fs_host_read_bytes_v2(
                        &r->members[mapping->stripe[stripe].member].host,
                        mapping->stripe[stripe].physical+physical_delta,scratch,r->sector);
                    if(rc!=IFS_FS_OK)break;
                    uint8_t coefficient=raid6_power(2u,data-1u-data_index);
                    for(uint32_t byte=0;byte<r->sector;++byte) {
                        p[byte]^=scratch[byte];
                        if(parity==2u)q[byte]^=raid6_multiply(scratch[byte],coefficient);
                    }
                }
                if(rc!=IFS_FS_OK)break;
                unsigned p_index=(unsigned)((full+data)%mapping->stripes);
                unsigned q_index=(p_index+1u)%mapping->stripes;
                rc=ifs_fs_host_read_bytes_v2(
                    &r->members[mapping->stripe[p_index].member].host,
                    mapping->stripe[p_index].physical+physical_delta,stored,r->sector);
                if(rc!=IFS_FS_OK)break;
                if(memcmp(stored,p,r->sector)) {
                    ++*count;
                    if(repair) {
                        r->stale=true;
                        rc=ifs_fs_host_write_bytes_v2(
                            &r->members[mapping->stripe[p_index].member].host,
                            mapping->stripe[p_index].physical+physical_delta,p,r->sector);
                        if(rc!=IFS_FS_OK)break;
                        changed=true;
                    }
                }
                if(parity==2u && rc==IFS_FS_OK) {
                    rc=ifs_fs_host_read_bytes_v2(
                        &r->members[mapping->stripe[q_index].member].host,
                        mapping->stripe[q_index].physical+physical_delta,stored,r->sector);
                    if(rc!=IFS_FS_OK)break;
                    if(memcmp(stored,q,r->sector)) {
                        ++*count;
                        if(repair) {
                            r->stale=true;
                            rc=ifs_fs_host_write_bytes_v2(
                                &r->members[mapping->stripe[q_index].member].host,
                                mapping->stripe[q_index].physical+physical_delta,q,r->sector);
                            if(rc!=IFS_FS_OK)break;
                            changed=true;
                        }
                    }
                }
            }
    }
    if(rc==IFS_FS_OK && changed) {
        for(size_t member=0;member<r->member_count;++member)
            if(r->members[member].host.flush(r->members[member].host.context))
                {rc=IFS_FS_IO_ERROR;break;}
        if(rc==IFS_FS_OK)r->stale=false;
    }
    release(r,memory);return rc;
}

int btrfs_reader_scrub(BtrfsReader *r, uint64_t *errors)
{
    if (!r || !errors) return IFS_FS_INVALID;
    int rc = btrfs_reader_check_superblocks(r, errors);
    if(rc==IFS_FS_OK)rc=scan_allocations(r,false,errors);
    return rc==IFS_FS_OK?scrub_parity(r,false,errors):rc;
}
static int verify_device_allocations(BtrfsReader *r);
int btrfs_reader_repair(BtrfsReader *r,uint64_t *repairs)
{
    if(!r || !repairs)return IFS_FS_INVALID;
    *repairs=0u;
    for(size_t member=0;member<r->member_count;++member) {
        IfsFsHostRuntimeV2 *host=&r->members[member].host;
        if((host->capabilities&IFS_FS_HOST_READ_ONLY) ||
           !(host->capabilities&IFS_FS_HOST_EXCLUSIVE) ||
           !(host->capabilities&IFS_FS_HOST_DURABLE) ||
           !host->write_at || !host->flush)return IFS_FS_ACCESS;
    }
    uint8_t *source=allocate(r,4096u),*raw=allocate(r,4096u),*expected=allocate(r,4096u);
    if(!source || !raw || !expected){release(r,expected);release(r,raw);release(r,source);
        return IFS_FS_NO_MEMORY;}
    const uint64_t mirrors[]={UINT64_C(65536),UINT64_C(64)*1024u*1024u,
        UINT64_C(256)*1024u*1024u*1024u};
    int rc=read_member_super(r,&r->members[0],source);
    if(rc!=IFS_FS_OK)goto done;
    for(size_t reverse_member=r->member_count;reverse_member;--reverse_member) {
        Member *member=&r->members[reverse_member-1u];
        rc=read_member_super(r,member,raw);if(rc!=IFS_FS_OK)goto done;
        uint8_t device_item[98];memcpy(device_item,raw+201,98);
        for(unsigned reverse=3u;reverse;--reverse) {
            uint64_t at=mirrors[reverse-1u];
            if(at>member->bytes || 4096u>member->bytes-at)continue;
            memcpy(expected,source,4096u);memcpy(expected+201,device_item,98);
            infiltratr_store_le64(expected+48,at);
            btrfs_seal_super(r->checksum_type,expected);
            rc=ifs_fs_host_read_bytes_v2(&member->host,at,raw,4096u);
            if(rc!=IFS_FS_OK)goto done;
            if(!memcmp(raw,expected,4096u))continue;
            rc=ifs_fs_host_write_bytes_v2(&member->host,at,expected,4096u);
            if(rc!=IFS_FS_OK)goto done;
            if(member->host.flush(member->host.context)!=0){rc=IFS_FS_IO_ERROR;goto done;}
            ++*repairs;
        }
    }
    rc=IFS_FS_OK;
done:
    release(r,expected);release(r,raw);release(r,source);
    if (rc == IFS_FS_OK) rc = verify_device_allocations(r);
    if(rc==IFS_FS_OK)rc=scan_allocations(r,true,repairs);
    return rc==IFS_FS_OK?scrub_parity(r,true,repairs):rc;
}
int btrfs_reader_metadata(BtrfsReader *r,const char *path,IfsFsMetadataV2 *out)
{
    if(!out || out->structure_bytes<sizeof(*out)) return IFS_FS_INVALID;
    File f;
    int rc=resolve_followed_target(r,path,&f);
    if(rc) return rc;
    *out=(IfsFsMetadataV2){.structure_bytes=sizeof(*out),
        .mask=IFS_FS_METADATA_CREATED|IFS_FS_METADATA_MODIFIED|
              IFS_FS_METADATA_ACCESSED|IFS_FS_METADATA_CHANGED|
              IFS_FS_METADATA_MODE|IFS_FS_METADATA_OWNER|IFS_FS_METADATA_GROUP|
              IFS_FS_METADATA_ATTRIBUTES,
        .created_ns=f.inode.otime,.modified_ns=f.inode.mtime,
        .accessed_ns=f.inode.atime,.changed_ns=f.inode.ctime,
        .mode=f.inode.mode,.owner=f.inode.uid,.group=f.inode.gid,
        .attributes=(uint32_t)f.inode.flags};
    if(f.inode.flags>UINT32_MAX)out->mask&=~IFS_FS_METADATA_ATTRIBUTES;
    if (f.subvolume_stub)
        out->mask = IFS_FS_METADATA_MODE | IFS_FS_METADATA_OWNER |
                    IFS_FS_METADATA_GROUP | IFS_FS_METADATA_ACCESSED;
    return IFS_FS_OK;
}
typedef struct {
    const char *key;uint32_t key_length;
    void *data;uint32_t capacity,bytes,found;
} XattrSearch;
static int xattr_item(BtrfsReader *r,Key key,const uint8_t *p,uint32_t size,void *context)
{
    (void)r;XattrSearch *search=context;
    while(size) {
        if(size<30u)return IFS_FS_CORRUPT;
        uint32_t data_length=le16(p+25),name_length=le16(p+27);
        if(!name_length || name_length>255u || name_length>size-30u ||
           data_length>size-30u-name_length || memchr(p+30,0,name_length))
            return IFS_FS_CORRUPT;
        if (p[29] != 8 || btrfs_name_hash(p + 30, name_length) != key.offset)
            return IFS_FS_CORRUPT;
        if(name_length==search->key_length &&
           !memcmp(p+30,search->key,name_length)) {
            if(search->found)return IFS_FS_CORRUPT;
            if(data_length>search->capacity || (!search->data && data_length))
                return IFS_FS_NO_SPACE;
            if(data_length)memcpy(search->data,p+30+name_length,data_length);
            search->bytes=data_length;search->found=1u;
        }
        uint32_t record=30u+name_length+data_length;p+=record;size-=record;
    }
    return IFS_FS_OK;
}
int btrfs_reader_get_xattr(BtrfsReader *r,const char *path,const char *key,
                           void *data,uint32_t capacity,uint32_t *bytes)
{
    if(!bytes || !key)return IFS_FS_INVALID;
    *bytes=0u;
    uint32_t length=0u;while(length<=255u && key[length])++length;
    if(!length || length>255u)return IFS_FS_INVALID;
    File f;int rc=resolve_followed_target(r,path,&f);
    if(rc!=IFS_FS_OK)return rc;
    if (f.subvolume_stub)
        return IFS_FS_NOT_FOUND;
    XattrSearch search={.key=key,.key_length=length,.data=data,.capacity=capacity};
    Key item = {f.id, XATTR_ITEM, btrfs_name_hash((const uint8_t *)key, length)};
    rc = walk(r, f.tree, NULL, NULL, item, item, false, xattr_item, &search);
    if(rc!=IFS_FS_OK)return rc;
    if(!search.found)return IFS_FS_NOT_FOUND;
    *bytes=search.bytes;return IFS_FS_OK;
}
int btrfs_reader_get_acl(BtrfsReader *r,const char *path,void *data,
                         uint32_t capacity,uint32_t *bytes)
{
    /* Btrfs stores the POSIX access ACL as an ordinary native xattr. Keep its
     * versioned little-endian payload intact for the Common security layer. */
    return btrfs_reader_get_xattr(r,path,"system.posix_acl_access",data,capacity,bytes);
}
int btrfs_reader_stat(BtrfsReader *r, const char *path, IfsFsEntryV2 *out)
{
    File f;
    int rc = resolve_followed_target(r,path,&f);
    if(rc!=IFS_FS_OK)return rc;
    const char *name=path;
    for(const char *p=path;*p;++p)if(*p=='/')name=p+1;
    size_t n=*name?strlen(name):1;
    if(!*name)name="/";
    return entry(&f,name,n,out);
}
/* Namespace creation needs an lstat-style existence check: parent symlinks
 * are followed, but a final dangling symlink is still an existing directory
 * entry and must never be replaced by OPEN_CREATE. */
int btrfs_reader_stat_nofollow(BtrfsReader *r,const char *path,IfsFsEntryV2 *out)
{
    File f;
    int rc=resolve_followed_entry(r,path,&f);
    if(rc!=IFS_FS_OK)return rc;
    const char *name=path;
    for(const char *p=path;*p;++p)if(*p=='/')name=p+1;
    size_t n=*name?strlen(name):1;
    if(!*name)name="/";
    return entry(&f,name,n,out);
}
int btrfs_reader_list(BtrfsReader *r, const char *path, uint32_t index, IfsFsEntryV2 *out)
{
    File f;
    int rc = resolve_open_target(r,path,true,&f);
    if (rc != IFS_FS_OK)
        return rc;
    if ((f.inode.mode & 0170000u) != 0040000u)
        return IFS_FS_INVALID;
    if (f.subvolume_stub)
        return IFS_FS_END;
    DirectorySearch d = {.skip = index};
    rc = range(r, f.tree, f.id, DIR_INDEX, dir_item, &d);
    if (rc != STOP)
        return rc == IFS_FS_OK ? IFS_FS_END : rc;
    rc = follow(r, &f, &d);
    return rc == IFS_FS_OK ? entry(&f, d.name, d.length, out) : rc;
}

typedef struct {
    uint64_t at, end;
    uint8_t *dest, *sector;
} DataRead;
/* Each checksum item covers successive full filesystem sectors. Even a
 * one-byte caller read checks the complete sector before copying its slice. */
static int checked_sectors(BtrfsReader *r, Key k, const uint8_t *p, uint32_t size, void *ctx)
{
    DataRead *d = ctx;
    unsigned width = btrfs_digest_size(r->checksum_type);
    if (!width || !size || size % width || k.offset % r->sector)
        return IFS_FS_CORRUPT;
    uint64_t span = (uint64_t)(size / width) * r->sector;
    if (span > UINT64_MAX - k.offset || d->at < k.offset || d->at - k.offset >= span)
        return IFS_FS_CORRUPT;
    while (d->at < d->end && d->at - k.offset < span) {
        uint64_t skip = d->at % r->sector, base = d->at - skip;
        if (r->host.cancelled && r->host.cancelled(r->host.context))
            return IFS_FS_BUSY;
        const uint8_t *checksum = p + width * ((base - k.offset) / r->sector);
        int rc = read_verified_sector(r, base, d->sector, checksum);
        if (rc != IFS_FS_OK)
            return rc;
        uint64_t n = r->sector - skip < d->end - d->at ? r->sector - skip : d->end - d->at;
        memcpy(d->dest, d->sector + skip, (size_t)n);
        d->dest += n;
        d->at += n;
    }
    return STOP;
}
static int checked_data(BtrfsReader *r, uint64_t at, uint8_t *dest, uint64_t length)
{
    if (length > UINT64_MAX - at)
        return IFS_FS_CORRUPT;
    DataRead d = {at, at + length, dest, allocate(r, r->sector)};
    if (!d.sector)
        return IFS_FS_NO_MEMORY;
    int rc = IFS_FS_OK;
    while (d.at < d.end) {
        Key low = {UINT64_MAX - 9, EXTENT_CSUM, 0},
            high = {low.id, low.type, d.at - d.at % r->sector};
        rc = walk(r, r->checksums, NULL, NULL, low, high, true, checked_sectors, &d);
        if (rc != STOP) {
            if (rc == IFS_FS_OK)
                rc = IFS_FS_CORRUPT;
            break;
        }
        rc = IFS_FS_OK;
    }
    release(r, d.sector);
    return rc;
}
static int read_file_data(BtrfsReader *r, uint64_t at, uint8_t *dest, uint64_t bytes,
                          uint64_t flags)
{
    if (bytes > UINT64_MAX - at)
        return IFS_FS_CORRUPT;
    if (flags & 1u) {
        /* NODATASUM extents have no checksum item. An I/O failure can
         * select the other DUP stripe, but successful reads have no data
         * checksum to adjudicate differences between the two copies. */
        while (bytes) {
            if (r->host.cancelled && r->host.cancelled(r->host.context))
                return IFS_FS_BUSY;
            uint32_t count = r->sector - (uint32_t)(at % r->sector);
            if (bytes < count)
                count = (uint32_t)(bytes);
            int rc = logical_read_copy(r, at, dest, count, 1, 0);
            if (rc == IFS_FS_IO_ERROR) {
                int alternate = logical_read_copy(r, at, dest, count, 1, 1);
                if (alternate != IFS_FS_NOT_FOUND)
                    rc = alternate;
            }
            if (rc != IFS_FS_OK)
                return rc;
            bytes -= count;
            at += count;
            dest += count;
        }
        return IFS_FS_OK;
    }
    return checked_data(r, at, dest, bytes);
}
typedef struct {
    uint64_t offset, end, previous_end, file_size, flags;
    uint8_t *dest;
} FileRead;
static int read_zstd_extent(BtrfsReader *r, const uint8_t *input, size_t bytes,
                            uint8_t *plain, size_t ram, bool regular)
{
    void *workspace = allocate(r, bt_zstd_space());
    if (!workspace)
        return IFS_FS_NO_MEMORY;
    bool valid = bt_zstd_decode(input, bytes, plain, ram, regular ? r->sector : 1, workspace);
    release(r, workspace);
    return valid ? IFS_FS_OK : IFS_FS_CORRUPT;
}
static int decode_extent(BtrfsReader *r, uint8_t codec, const uint8_t *input, uint32_t bytes,
                         uint8_t *plain, size_t length, bool regular)
{
    if (codec == 1)
        return inflate_btrfs_extent(input, bytes, plain, length, regular);
    if (codec == 2)
        return lzo_btrfs_extent(input, bytes, plain, length, r->sector, regular);
    return read_zstd_extent(r, input, bytes, plain, length, regular);
}

static int read_extent(BtrfsReader *r, Key k, const uint8_t *p, uint32_t size, void *ctx)
{
    FileRead *d = ctx;
    if (size < 21 || k.offset % r->sector || k.offset < d->previous_end)
        return IFS_FS_CORRUPT;
    uint8_t type = p[20];
    uint64_t ram = le64(p + 8), len;
    if (type == 0) {
        if (k.offset || !ram || ram != d->file_size)
            return IFS_FS_CORRUPT;
        len = ram;
    } else {
        if ((type != 1 && type != 2) || size != 53)
            return IFS_FS_CORRUPT;
        len = le64(p + 45);
        if (!len || len % r->sector)
            return IFS_FS_CORRUPT;
    }
    if (len > UINT64_MAX - k.offset)
        return IFS_FS_CORRUPT;
    if (!r->implicit_holes && k.offset > d->previous_end && k.offset > d->offset &&
        d->previous_end < d->end)
        return IFS_FS_CORRUPT;
    d->previous_end = k.offset + len;
    uint64_t lo = k.offset > d->offset ? k.offset : d->offset,
             hi = d->previous_end < d->end ? d->previous_end : d->end;
    if (hi <= lo)
        return IFS_FS_OK;
    if (p[16] > 3 || p[17] || le16(p + 18))
        return IFS_FS_UNSUPPORTED;
    uint8_t *dest = d->dest + (lo - d->offset);
    if (p[16]) {
        /* The file extent may reference a slice of a larger compressed
         * allocation. Decode the allocation once, then apply its offset. */
        if (type == 2 || !ram || ram > 128u * 1024u)
            return IFS_FS_CORRUPT;
        uint64_t delta = 0;
        uint8_t *encoded = NULL;
        const uint8_t *input = p + 21;
        uint32_t bytes = size - 21;
        int rc = IFS_FS_OK;
        if (type == 1) {
            uint64_t disk = le64(p + 21), stored = le64(p + 29);
            delta = le64(p + 37);
            if (!disk || disk % r->sector || !stored || stored % r->sector ||
                stored > 128u * 1024u || delta > ram || len > ram - delta)
                return IFS_FS_CORRUPT;
            bytes = (uint32_t)stored;
            encoded = allocate(r, bytes);
            if (!encoded)
                return IFS_FS_NO_MEMORY;
            rc = read_file_data(r, disk, encoded, bytes, d->flags);
            input = encoded;
        }
        if (rc == IFS_FS_OK) {
            uint8_t *plain = allocate(r, (size_t)ram);
            if (!plain)
                rc = IFS_FS_NO_MEMORY;
            else {
                rc = decode_extent(r, p[16], input, bytes, plain, (size_t)ram, type == 1);
                /* mkfs.btrfs may end the compressed stream exactly at EOF
                 * while the extent metadata covers the whole last sector.
                 * Only retry that precise length for a terminal allocation.
                 * The request is already bounded by EOF. Never expose the
                 * undecoded suffix or accept a short interior extent. */
                if (rc == IFS_FS_CORRUPT && type == 1 && delta + len == ram &&
                    d->previous_end > d->file_size &&
                    d->previous_end - d->file_size < r->sector) {
                    size_t exact = (size_t)(delta + (d->file_size - k.offset));
                    rc = decode_extent(r, p[16], input, bytes, plain, exact, true);
                }
            }
            if (rc == IFS_FS_OK)
                memcpy(dest, plain + delta + (lo - k.offset), (size_t)(hi - lo));
            release(r, plain);
        }
        release(r, encoded);
        return rc;
    }
    if (type == 0) {
        if (size - 21 != ram)
            return IFS_FS_CORRUPT;
        memcpy(dest, p + 21 + (lo - k.offset), (size_t)(hi - lo));
        return IFS_FS_OK;
    }
    uint64_t disk = le64(p + 21), disk_len = le64(p + 29), delta = le64(p + 37);
    if (!disk)
        return (!disk_len && !delta && type == 1) ? IFS_FS_OK : IFS_FS_CORRUPT;
    if (disk % r->sector || disk_len % r->sector || delta % r->sector || ram != disk_len ||
        delta > disk_len || len > disk_len - delta || disk_len > UINT64_MAX - disk)
        return IFS_FS_CORRUPT;
    if (type == 2)
        return IFS_FS_OK; /* unwritten reservation */
    return read_file_data(r, disk + delta + (lo - k.offset), dest, hi - lo, d->flags);
}
static int read_contents(BtrfsReader *r,const File *f,uint64_t offset,void *out,uint32_t bytes)
{
    if (bytes && !out)
        return IFS_FS_INVALID;
    if (offset > f->inode.size || bytes > f->inode.size - offset)
        return IFS_FS_INVALID;
    if (!bytes)
        return IFS_FS_OK;
    /* Gaps between file extents and explicit/preallocated holes read as zero. */
    memset(out, 0, bytes);
    FileRead d = {offset, offset + bytes, 0, f->inode.size, f->inode.flags, out};
    int rc = walk(r, f->tree, NULL, NULL, (Key){f->id, EXTENT_DATA, 0},
              (Key){f->id, EXTENT_DATA, d.end - 1}, false, read_extent, &d);
    if (rc == IFS_FS_OK && !r->implicit_holes && d.previous_end < d.end)
        return IFS_FS_CORRUPT;
    return rc;
}
int btrfs_reader_read(BtrfsReader *r, const char *path, uint64_t offset, void *out, uint32_t bytes)
{
    File f;
    int rc=resolve_open_target(r,path,false,&f);
    if(rc!=IFS_FS_OK)return rc;
    if((f.inode.mode&0170000u)!=0100000u)return IFS_FS_UNSUPPORTED;
    return read_contents(r,&f,offset,out,bytes);
}
/* Resolve handle paths in the mounted subvolume namespace. Keep the actual
 * target path on the handle so later reads address the same directory entry.
 * Relative links begin in the containing directory, including at subvolume
 * boundaries. An absolute link restarts at the mounted root. */
static int resolve_open_path(BtrfsReader *r,const char *path,bool nofollow,bool directory,
                             bool allow_missing,char **target,uint64_t *size)
{
    if (!r || !target || !size || !path || path[0]!='/')
        return IFS_FS_INVALID;
    *target=NULL;
    size_t bytes=strlen(path);
    if (bytes==SIZE_MAX) return IFS_FS_NO_SPACE;
    size_t capacity=bytes+1 < 4096 ? 4096 : bytes+1;
    char *canonical=allocate(r,capacity), *pending=allocate(r,capacity);
    int rc=IFS_FS_NO_MEMORY;
    if (!canonical || !pending) goto done;
    memcpy(pending,path,bytes+1);
    canonical[0]='/'; canonical[1]=0;
    size_t used=1;
    char *cursor=pending;
    unsigned links=0;bool missing=false;
    File f;
    const char *name;
    size_t n;
    rc=resolve(r,canonical,&f,&name,&n);
    while (rc==IFS_FS_OK && *cursor) {
        if ((f.inode.mode & 0170000u)!=0040000u) { rc=IFS_FS_NOT_FOUND; break; }
        if (*cursor=='/') { ++cursor; continue; }
        const char *component=cursor;
        while (*cursor && *cursor!='/') ++cursor;
        n=(size_t)(cursor-component);
        if (n>255) { rc=IFS_FS_INVALID; break; }
        if (n==1 && component[0]=='.') continue;
        if (n==2 && !memcmp(component,"..",2)) {
            while (used>1 && canonical[used-1]!='/') --used;
            if (used>1) --used;
            canonical[used]=0;
            rc=resolve(r,canonical,&f,&name,&n);
            continue;
        }
        if (f.subvolume_stub) { rc=IFS_FS_NOT_FOUND; break; }
        DirectorySearch d={.match=component,.length=(uint32_t)n};
        rc=range(r,f.tree,f.id,DIR_INDEX,dir_item,&d);
        if (rc!=IFS_FS_OK) break;
        if (!d.found) {
            if(!allow_missing || *cursor) { rc=IFS_FS_NOT_FOUND; break; }
            size_t separator=used!=1;
            if(n+separator>=capacity-used){rc=IFS_FS_NO_SPACE;break;}
            if(separator)canonical[used++]='/';
            memcpy(canonical+used,component,n);used+=n;canonical[used]=0;
            missing=true;break;
        }
        File child=f;
        rc=follow(r,&child,&d);
        if (rc!=IFS_FS_OK) break;
        if ((child.inode.mode & 0170000u)==0120000u) {
            /* Common V2 NOFOLLOW applies to the final pathname component,
             * exactly like the native open contract. It must not prevent an
             * intermediate directory symlink from resolving. */
            const char *tail=cursor;
            while(*tail=='/')++tail;
            if ((nofollow && !*tail) || ++links>40) { rc=IFS_FS_UNSUPPORTED; break; }
            uint64_t length=child.inode.size;
            size_t remaining=strlen(cursor);
            if (!length || length>4095 || length>=capacity-remaining) {
                rc=IFS_FS_INVALID; break;
            }
            memmove(pending+(size_t)length,cursor,remaining+1);
            rc=read_contents(r,&child,0,pending,(uint32_t)length);
            if (rc!=IFS_FS_OK) break;
            if (memchr(pending,0,(size_t)length)) { rc=IFS_FS_CORRUPT; break; }
            cursor=pending;
            if (*cursor=='/') {
                used=1; canonical[used]=0;
                rc=resolve(r,canonical,&f,&name,&n);
            }
            continue;
        }
        size_t separator=used!=1;
        if (n+separator>=capacity-used) { rc=IFS_FS_NO_SPACE; break; }
        if (separator) canonical[used++]='/';
        memcpy(canonical+used,component,n);
        used+=n; canonical[used]=0;
        f=child;
        /* Leave a trailing slash for directory validation on the next turn. */
        if (*cursor=='/' && (f.inode.mode & 0170000u)==0040000u) ++cursor;
    }
    if (rc==IFS_FS_OK && !missing &&
        (f.inode.mode & 0170000u)!=(directory?0040000u:0100000u))
        rc=directory?IFS_FS_INVALID:IFS_FS_UNSUPPORTED;
    if (rc==IFS_FS_OK) { *size=missing?0:f.inode.size; *target=canonical; canonical=NULL; }
done:
    release(r,canonical); release(r,pending);
    return rc;
}
int btrfs_reader_open_path(BtrfsReader *r,const char *path,bool nofollow,bool directory,
                           char **target,uint64_t *size)
{
    return resolve_open_path(r,path,nofollow,directory,false,target,size);
}
int btrfs_reader_create_path(BtrfsReader *r,const char *path,char **target)
{
    uint64_t size;
    return resolve_open_path(r,path,false,false,true,target,&size);
}
int btrfs_reader_readlink(BtrfsReader *r,const char *path,char *out,
                          uint32_t capacity,uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0u;
    File f;
    int rc=resolve_followed_entry(r,path,&f);
    if(rc!=IFS_FS_OK)return rc;
    if((f.inode.mode&0170000u)!=0120000u)return IFS_FS_INVALID;
    if(!f.inode.size || f.inode.size>=capacity || f.inode.size>UINT32_MAX || !out)
        return IFS_FS_NO_SPACE;
    rc=read_contents(r,&f,0u,out,(uint32_t)f.inode.size);
    if(rc!=IFS_FS_OK)return rc;
    if(memchr(out,0,(size_t)f.inode.size))return IFS_FS_CORRUPT;
    out[f.inode.size]=0;*written=(uint32_t)f.inode.size;return IFS_FS_OK;
}

/* A Common V2 extent is a physical single-device byte range, never a
 * Btrfs logical bytenr. Plain inline bytes live in the containing leaf;
 * compressed, mirrored and striped data cannot be represented by this contract. */
typedef struct {
    uint64_t size,logical,index,first,item_at;
    uint32_t count,capacity;
    IfsFsExtentV2 *out;
    IfsFsExtentV2 run;
    bool preallocated;
} FileMap;
static void finish_map_run(FileMap *m)
{
    if(!m->run.length)return;
    if(m->index>=m->first && m->count<m->capacity)
        m->out[m->count++]=m->run;
    ++m->index;
    m->run=(IfsFsExtentV2){0};
}
static int map_extent(BtrfsReader *r,Key k,const uint8_t *p,uint32_t size,void *ctx)
{
    FileMap *m=ctx;
    if(r->host.cancelled && r->host.cancelled(r->host.context))return IFS_FS_BUSY;
    if(size<21u || k.offset%r->sector)return IFS_FS_CORRUPT;
    if(k.offset>=m->size)return IFS_FS_OK;
    if(k.offset<m->logical)return IFS_FS_CORRUPT;
    if(k.offset!=m->logical) {
        if(!r->implicit_holes)return IFS_FS_CORRUPT;
        finish_map_run(m);m->logical=k.offset;
    }
    if(p[16] || p[17] || le16(p+18))return IFS_FS_UNSUPPORTED;
    if(!p[20]) {
        const uint64_t ram=le64(p+8);
        if(k.offset || !ram || ram!=m->size || size-21u!=ram)return IFS_FS_CORRUPT;
        /* The visitor has validated the leaf and the exact payload size.
         * Inline bytes start after the 21-byte file-extent header. Do not
         * invent a data block for them or count them as free space. */
        if(m->item_at>UINT64_MAX-21u)return IFS_FS_CORRUPT;
        const uint64_t at=m->item_at+21u;
        for(size_t i=0;i<r->mappings;++i) {
            const Mapping *chunk=&r->map[i];
            if(at<chunk->logical || at-chunk->logical>=chunk->length)continue;
            const uint64_t delta=at-chunk->logical;
            if(!(chunk->flags&4u) || ram>chunk->length-delta)return IFS_FS_CORRUPT;
            if(chunk->stripes!=1u || chunk->stripe[0].device!=r->device)
                return IFS_FS_UNSUPPORTED;
            m->run=(IfsFsExtentV2){0,chunk->stripe[0].physical+delta,ram,0u,0u};
            m->logical=ram;
            return IFS_FS_OK;
        }
        return IFS_FS_CORRUPT;
    }
    if((p[20]!=1u && p[20]!=2u) || size!=53u)return IFS_FS_CORRUPT;
    const uint64_t ram=le64(p+8),disk=le64(p+21),disk_len=le64(p+29),
                   delta=le64(p+37),len=le64(p+45);
    /* Only the last sector may extend beyond EOF. The public byte range
     * below excludes its padding. */
    if(!len || len%r->sector ||
       (len>m->size-m->logical && len-(m->size-m->logical)>=r->sector))
        return IFS_FS_CORRUPT;
    if(!disk) {
        if(disk_len || delta || p[20]!=1u)return IFS_FS_CORRUPT;
        finish_map_run(m);m->logical+=len;
        return IFS_FS_OK;
    }
    if(disk%r->sector || disk_len%r->sector || delta%r->sector ||
       ram!=disk_len || delta>disk_len || len>disk_len-delta ||
       disk_len>UINT64_MAX-disk)
        return IFS_FS_CORRUPT;
    if(p[20]==2u)m->preallocated=true;
    const uint64_t at=disk+delta;
    const uint64_t length=len<m->size-m->logical?len:m->size-m->logical;
    for(size_t i=0u;i<r->mappings;++i) {
        const Mapping *chunk=&r->map[i];
        if(at<chunk->logical || at-chunk->logical>=chunk->length)continue;
        const uint64_t within=at-chunk->logical;
        if(!(chunk->flags&1u) || len>chunk->length-within)return IFS_FS_CORRUPT;
        if(chunk->stripes!=1u)return IFS_FS_UNSUPPORTED;
        const uint64_t physical=chunk->stripe[0].physical+within;
        if(m->run.length && m->run.physical_offset+m->run.length==physical)
            m->run.length+=length;
        else {
            finish_map_run(m);
            m->run=(IfsFsExtentV2){m->logical,physical,length,0u,0u};
        }
        m->logical+=length;
        return IFS_FS_OK;
    }
    return IFS_FS_CORRUPT;
}
static int walk_file_map(BtrfsReader *r,File file,FileMap *map)
{
    return walk_located(r,file.tree,NULL,NULL,(Key){file.id,EXTENT_DATA,0},
        (Key){file.id,EXTENT_DATA,UINT64_MAX},false,map_extent,map,&map->item_at);
}
int btrfs_reader_map(BtrfsReader *r,const char *path,uint64_t first,
                     IfsFsExtentV2 *out,uint32_t capacity,uint32_t *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0u;
    if(!r || !out || !capacity)return IFS_FS_INVALID;
    File f;
    int rc=resolve_open_target(r,path,false,&f);
    if(rc!=IFS_FS_OK)return rc;
    if((f.inode.mode&0170000u)!=0100000u)return IFS_FS_UNSUPPORTED;
    if(!f.inode.size)return IFS_FS_END;
    FileMap m={.size=f.inode.size,.first=first,.capacity=capacity,.out=out};
    rc=walk_file_map(r,f,&m);
    if(rc!=IFS_FS_OK)return rc;
    if(m.logical!=m.size) {
        if(!r->implicit_holes)return IFS_FS_CORRUPT;
        finish_map_run(&m);m.logical=m.size;
    }
    finish_map_run(&m);
    *written=m.count;
    return m.count?IFS_FS_OK:IFS_FS_END;
}

typedef struct {
    const Mapping *chunk;
    uint64_t base, logical, cursor, limit, previous;
    IfsFsAllocationRangeV2 *out;
    uint32_t count, capacity;
    uint64_t owned, advertised;
    bool accounting, have_group;
} AllocationPage;

static int allocation_span(AllocationPage *p, uint64_t end, unsigned state)
{
    if (end > p->limit)
        end = p->limit;
    if (end <= p->cursor)
        return IFS_FS_OK;
    uint64_t length = end - p->cursor;
    if (p->count && p->out[p->count-1].state == state)
        p->out[p->count-1].length += length;
    else {
        if (p->count == p->capacity)
            return STOP;
        p->out[p->count++] = (IfsFsAllocationRangeV2){p->cursor,length,state,0};
    }
    p->cursor = end;
    return IFS_FS_OK;
}

static int allocation_record(BtrfsReader *r, Key k, const uint8_t *v, uint32_t size, void *ctx)
{
    AllocationPage *p = ctx;
    if (k.type == 192 && p->accounting) {
        if (p->have_group || size != 24 || k.id != p->chunk->logical ||
            k.offset != p->chunk->length || le64(v+8) != 256 ||
            le64(v+16) != p->chunk->flags || le64(v) > k.offset)
            return IFS_FS_CORRUPT;
        p->have_group = true;
        p->advertised = le64(v);
        return IFS_FS_OK;
    }
    if (k.type != 168 && k.type != 169)
        return IFS_FS_OK;
    uint64_t length = k.type == 169 ? r->node : k.offset;
    if (size < 24 || !le64(v) || !length || k.id % r->sector || length % r->sector ||
        k.id < p->previous || length > p->chunk->length - (k.id - p->chunk->logical))
        return IFS_FS_CORRUPT;
    uint64_t flags = le64(v+16);
    if ((flags & 3) == 2) {
        if (!(p->chunk->flags & 6) || length != r->node)
            return IFS_FS_CORRUPT;
    } else if ((flags & 3) != 1 || k.type != 168 || !(p->chunk->flags & 1))
        return IFS_FS_CORRUPT;
    p->previous = k.id + length;
    if (p->accounting) {
        p->owned += length; /* nonoverlapping ranges bounded by chunk length */
        return IFS_FS_OK;
    }
    uint64_t logical_end=p->logical+(p->limit-p->base);
    if (k.id+length<=p->logical || k.id>=logical_end)
        return IFS_FS_OK;
    uint64_t begin=k.id<p->logical?p->logical:k.id;
    uint64_t end=k.id+length<logical_end?k.id+length:logical_end;
    uint64_t physical = p->base + (begin - p->logical);
    int rc = allocation_span(p, physical, (p->chunk->flags & 1) ?
                             IFS_FS_SPACE_FREE : IFS_FS_SPACE_RESERVED);
    if (rc == IFS_FS_OK)
        rc = allocation_span(p, physical + (end-begin), IFS_FS_SPACE_ALLOCATED);
    return p->cursor == p->limit ? STOP : rc;
}

typedef struct {
    const Mapping *chunk;
    uint64_t cursor, end, previous;
    bool info, bitmap;
} FreeSpaceRange;

static int confirm_free_item(BtrfsReader *r, Key k, const uint8_t *data,
                             uint32_t size, void *context)
{
    FreeSpaceRange *range = context;
    if (k.type == 198) {
        if (range->info || k.id != range->chunk->logical ||
            k.offset != range->chunk->length || size != 8 || (le32(data+4) & ~1u))
            return IFS_FS_CORRUPT;
        range->info = true;
        range->bitmap = (le32(data+4) & 1u) != 0;
        return IFS_FS_OK;
    }
    if (!range->info || k.type != (range->bitmap ? 200u : 199u) ||
        !k.offset || k.id % r->sector || k.offset % r->sector ||
        k.id < range->previous || k.offset > range->chunk->length-(k.id-range->chunk->logical))
        return IFS_FS_CORRUPT;
    uint64_t sectors = k.offset / r->sector;
    if (range->bitmap ? size != (sectors+7)/8 : size != 0)
        return IFS_FS_CORRUPT;
    range->previous = k.id + k.offset;
    if (range->cursor >= range->previous)
        return IFS_FS_OK;
    if (k.id > range->cursor)
        return IFS_FS_CORRUPT;
    uint64_t end = range->previous < range->end ? range->previous : range->end;
    if (range->bitmap) {
        uint64_t first = (range->cursor-k.id)/r->sector;
        uint64_t last = (end-1-k.id)/r->sector;
        for (uint64_t bit=first; bit<=last; ++bit)
            if (!(data[bit/8] & (1u << (bit%8))))
                return IFS_FS_CORRUPT;
    }
    range->cursor = end;
    return end == range->end ? STOP : IFS_FS_OK;
}

static int confirm_free_ranges(BtrfsReader *r, const AllocationPage *page)
{
    for (unsigned i=0; i<page->count; ++i) {
        const IfsFsAllocationRangeV2 *span = &page->out[i];
        if (span->state != IFS_FS_SPACE_FREE)
            continue;
        uint64_t start = page->logical + (span->physical_offset-page->base);
        FreeSpaceRange range = {.chunk=page->chunk, .cursor=start, .end=start+span->length,
                                .previous=page->chunk->logical};
        Key low={page->chunk->logical,0,0}, high={range.end-1,UINT8_MAX,UINT64_MAX};
        int rc=walk(r,r->free_space,NULL,NULL,low,high,false,confirm_free_item,&range);
        if (rc!=STOP)
            return rc==IFS_FS_OK ? IFS_FS_CORRUPT : rc;
    }
    return IFS_FS_OK;
}

static void reservation_window(uint64_t first, uint64_t begin, uint64_t end,
                               uint64_t *limit, bool *reserved)
{
    if (first >= end)
        return;
    uint64_t boundary = begin;
    if (first >= begin) {
        *reserved = true;
        boundary = end;
    }
    if (boundary < *limit)
        *limit = boundary;
}

typedef struct {
    uint64_t device, bytes, previous_end, stripes;
} DeviceExtents;

static int account_device_extent(BtrfsReader *r, Key key, const uint8_t *p, uint32_t size,
                                 void *ctx)
{
    DeviceExtents *d = ctx;
    if (size != 48 || le64(p) != 3 || le64(p+8) != 256 || key.offset < d->previous_end)
        return IFS_FS_CORRUPT;
    uint64_t logical = le64(p+16), length = le64(p+24);
    for (size_t i=0; i<r->mappings; ++i) {
        const Mapping *m = &r->map[i];
        if (logical != m->logical || length != mapping_stripe_span(m))
            continue;
        for (unsigned j=0; j<m->stripes; ++j) {
            if (m->stripe[j].device == d->device && key.offset == m->stripe[j].physical) {
                d->bytes += length;
                d->previous_end = key.offset + length;
                ++d->stripes;
                return IFS_FS_OK;
            }
        }
    }
    return IFS_FS_CORRUPT;
}

static int verify_device_allocations(BtrfsReader *r)
{
    Root devices;
    int rc = lookup_root(r, 4, &devices);
    if (rc != IFS_FS_OK)
        return rc;
    for (size_t member = 0; member < r->member_count; ++member) {
        DeviceExtents d = {.device = r->members[member].device};
        rc = range(r, devices.tree, d.device, 204, account_device_extent, &d);
        if (rc != IFS_FS_OK)
            return rc;
        uint64_t stripes = 0;
        for (size_t i=0; i<r->mappings; ++i)
            for (unsigned j=0; j<r->map[i].stripes; ++j)
                stripes += r->map[i].stripe[j].device == d.device;
        if (d.stripes != stripes || d.bytes != r->members[member].allocated)
            return IFS_FS_CORRUPT;
    }
    return IFS_FS_OK;
}

int btrfs_reader_allocation(BtrfsReader *r, uint64_t first, IfsFsAllocationRangeV2 *out,
                            uint32_t capacity, uint32_t *written)
{
    if (!written)
        return IFS_FS_INVALID;
    *written = 0;
    if (!r || !out || !capacity || first > r->host.volume_bytes)
        return IFS_FS_INVALID;
    if (first == r->host.volume_bytes)
        return IFS_FS_END;
    AllocationPage page = {.cursor=first, .limit=r->host.volume_bytes, .out=out, .capacity=capacity};
    bool reserved = false;
    reservation_window(first, r->device_bytes, r->host.volume_bytes, &page.limit, &reserved);
    reservation_window(first, 0, UINT64_C(1)<<20, &page.limit, &reserved);
    const uint64_t mirrors[] = {UINT64_C(65536), UINT64_C(64)<<20, UINT64_C(256)<<30};
    for (unsigned i=0; i<3; ++i)
        reservation_window(first, mirrors[i], mirrors[i]+65536, &page.limit, &reserved);
    for (size_t i=0; i<r->mappings; ++i) {
        const Mapping *m = &r->map[i];
        const uint64_t span = mapping_stripe_span(m);
        const unsigned data_stripes = mapping_data_stripes(m);
        for (unsigned j=0; j<m->stripes; ++j) {
            if (m->stripe[j].device != r->device)
                continue;
            uint64_t base=m->stripe[j].physical, end=base+span;
            if (first >= end)
                continue;
            if (first < base) {
                if (base < page.limit)
                    page.limit = base;
                continue;
            }
            page.chunk=m;
            if (data_stripes > 1u) {
                uint64_t stripe_number=(first-base)/m->stripe_length;
                uint64_t physical_base=base+stripe_number*m->stripe_length;
                uint64_t profile=mapping_profile(m);
                unsigned data_index;
                if(profile==UINT64_C(0x80) || profile==UINT64_C(0x100)) {
                    unsigned rotated=(unsigned)((j+m->stripes-
                        stripe_number%m->stripes)%m->stripes);
                    if(rotated>=data_stripes) {
                        page.chunk=NULL;reserved=true;page.base=physical_base;
                        uint64_t stripe_end=physical_base+m->stripe_length;
                        if(stripe_end<page.limit)page.limit=stripe_end;
                        continue;
                    }
                    data_index=rotated;
                } else data_index=profile==UINT64_C(0x40)?j/2u:j;
                page.base=physical_base;
                page.logical=m->logical+
                    (stripe_number*data_stripes+data_index)*m->stripe_length;
                uint64_t stripe_end=physical_base+m->stripe_length;
                if(stripe_end<page.limit)page.limit=stripe_end;
            } else {
                page.base=base;
                page.logical=m->logical;
            }
            if (page.logical < 65536) {
                uint64_t prefix=65536-page.logical;
                if (prefix > page.limit-page.base) prefix=page.limit-page.base;
                reservation_window(first,page.base,page.base+prefix,&page.limit,&reserved);
            }
            if (end < page.limit)
                page.limit=end;
            /* A mirror stripe on either DUP replica excludes the same
             * logical stripe on its sibling from ordinary allocation. */
            for (unsigned sibling=0; sibling<m->stripes; ++sibling) {
                if (m->stripe[sibling].device != r->device)
                    continue;
                uint64_t other=m->stripe[sibling].physical;
                for (unsigned n=0; n<3; ++n) {
                    uint64_t lo=mirrors[n], hi=lo+65536;
                    uint64_t sibling_span=mapping_stripe_span(m);
                    if (lo >= other+sibling_span || hi <= other)
                        continue;
                    if (lo < other) lo=other;
                    if (hi > other+sibling_span) hi=other+sibling_span;
                    reservation_window(first, base+(lo-other), base+(hi-other),
                                       &page.limit, &reserved);
                }
            }
        }
    }
    int rc;
    if (reserved || !page.chunk) {
        if (!reserved) {
            /* Both allocation trees must account for exactly the same device
             * stripes before an unmapped gap can be reused for a new chunk. */
            rc=verify_device_allocations(r);
            if(rc!=IFS_FS_OK)return rc;
        }
        rc=allocation_span(&page,page.limit,reserved?IFS_FS_SPACE_RESERVED:IFS_FS_SPACE_FREE);
    } else {
        Root root;
        rc=lookup_root(r,2,&root);
        if (rc!=IFS_FS_OK)
            return rc;
        uint64_t start=page.chunk->logical;
        /* Newer volumes keep the usage item in a separate tree. Reconcile
         * its exact chunk geometry with the same allocation records. */
        page.previous=start;
        page.accounting=true;
        Key group_low={start,0,0};
        Key group_high={start+page.chunk->length-1,UINT8_MAX,UINT64_MAX};
        if (r->block_groups.logical) {
            Key item={start,192,page.chunk->length};
            rc=walk(r,r->block_groups,NULL,NULL,item,item,false,allocation_record,&page);
            if(rc!=IFS_FS_OK)return rc;
            if(!page.have_group)return IFS_FS_CORRUPT;
        }
        rc=walk(r,root.tree,NULL,NULL,group_low,group_high,false,allocation_record,&page);
        if(rc!=IFS_FS_OK)return rc;
        if(!page.have_group || page.owned!=page.advertised)return IFS_FS_CORRUPT;
        page.accounting=false;
        page.previous=start;
        Key low={start,0,0},
            high={page.logical+(page.limit-page.base)-1,UINT8_MAX,UINT64_MAX};
        rc=walk(r,root.tree,NULL,NULL,low,high,false,allocation_record,&page);
        if (rc==IFS_FS_OK)
            rc=allocation_span(&page,page.limit,(page.chunk->flags & 1) ?
                               IFS_FS_SPACE_FREE : IFS_FS_SPACE_RESERVED);
    }
    if (rc!=IFS_FS_OK && rc!=STOP)
        return rc;
    if (page.chunk && r->free_space.logical) {
        rc=confirm_free_ranges(r,&page);
        if(rc!=IFS_FS_OK)return rc;
    }
    *written=page.count;
    return IFS_FS_OK;
}

int btrfs_reader_trim(BtrfsReader *r, uint64_t offset, uint64_t length)
{
    if (r && r->expected_members != 1u)
        return IFS_FS_UNSUPPORTED;
    if (!r || offset > r->host.volume_bytes || length > r->host.volume_bytes - offset)
        return IFS_FS_INVALID;
    uint32_t sector = r->sector;
    if (offset % sector || length % sector)
        return IFS_FS_INVALID;
    if ((r->host.capabilities & IFS_FS_HOST_READ_ONLY) ||
        !(r->host.capabilities & IFS_FS_HOST_EXCLUSIVE))
        return IFS_FS_ACCESS;
    if (!(r->host.capabilities & IFS_FS_HOST_DISCARD) || !r->host.discard)
        return IFS_FS_UNSUPPORTED;
    if (!length)
        return IFS_FS_OK;
    int rc = verify_device_allocations(r);
    if (rc != IFS_FS_OK)
        return rc;
    uint64_t end = offset + length;
    IfsFsAllocationRangeV2 page[16];
    while (offset < end) {
        uint32_t count;
        rc = btrfs_reader_allocation(r, offset, page, 16, &count);
        if (rc != IFS_FS_OK)
            return rc;
        if (!count)
            return IFS_FS_CORRUPT;
        for (unsigned i=0; i<count && offset<end; ++i) {
            if (r->host.cancelled && r->host.cancelled(r->host.context))
                return IFS_FS_BUSY;
            uint64_t bytes = page[i].length;
            if (page[i].physical_offset != offset || !bytes)
                return IFS_FS_CORRUPT;
            if (bytes > end-offset)
                bytes = end-offset;
            if (page[i].state == IFS_FS_SPACE_FREE) {
                if (offset % sector || bytes % sector)
                    return IFS_FS_CORRUPT;
                if (r->host.discard(r->host.context, offset, bytes))
                    return IFS_FS_IO_ERROR;
            }
            offset += bytes;
        }
    }
    return IFS_FS_OK;
}

int btrfs_reader_open(const IfsFsHostRuntimeV2 *host, BtrfsReader **out)
{
    *out = NULL;
    BtrfsReader *r = host->allocate(host->context, sizeof(*r));
    if (!r)
        return IFS_FS_NO_MEMORY;
    memset(r, 0, sizeof(*r));
    size_t supplied =
        host->structure_bytes < sizeof(r->host) ? host->structure_bytes : sizeof(r->host);
    memcpy(&r->host, host, supplied);
    r->host.structure_bytes = (uint32_t)supplied;
    uint8_t *s = allocate(r, 4096),*candidate=allocate(r,4096);
    int rc=IFS_FS_NO_MEMORY,first_io=IFS_FS_OK,saw_magic=0,have=0;
    uint64_t best_generation=0u;uint8_t selected_fsid[16]={0};
    if(!s || !candidate)goto done;
    const uint64_t mirrors[]={UINT64_C(65536),UINT64_C(64)*1024u*1024u,
        UINT64_C(256)*1024u*1024u*1024u};
    for(unsigned mirror=0u;mirror<sizeof(mirrors)/sizeof(mirrors[0]);++mirror) {
        uint64_t where=mirrors[mirror];
        if(where>r->host.volume_bytes || 4096u>r->host.volume_bytes-where)continue;
        rc=ifs_fs_host_read_bytes_v2(&r->host,where,candidate,4096u);
        if(rc!=IFS_FS_OK){if(first_io==IFS_FS_OK)first_io=rc;continue;}
        if(memcmp(candidate+64,"_BHRfS_M",8u))continue;
        saw_magic=1;
        if(!btrfs_digest_matches(le16(candidate+196),candidate,candidate+32,4096u-32u) ||
           le64(candidate+48)!=where || candidate[198]>=8u ||
           candidate[199]>=8u || candidate[200]>=8u)continue;
        /* The supplied partition can have unused space after this member.
         * A mirror must fit inside the size recorded in its device item. */
        uint64_t member_bytes = le64(candidate + 209);
        if (member_bytes > r->host.volume_bytes || where > member_bytes ||
            4096u > member_bytes - where)
            continue;
        if(have && memcmp(selected_fsid,candidate+32,16u)){rc=IFS_FS_CORRUPT;goto done;}
        uint64_t generation=le64(candidate+72);
        if(!have || generation>best_generation) {
            memcpy(s,candidate,4096u);memcpy(selected_fsid,candidate+32,16u);
            best_generation=generation;have=1;
        }
    }
    if(!have){rc=saw_magic?IFS_FS_CORRUPT:
        (first_io!=IFS_FS_OK?first_io:IFS_FS_NOT_FOUND);goto done;}
    r->sector = le32(s + 144);
    r->node = le32(s + 148);
    r->device = le64(s + 201);
    r->checksum_type = le16(s + 196);
    r->device_bytes = le64(s + 209);
    r->device_allocated = le64(s + 217);
    r->generation = le64(s + 72);
    r->total=le64(s+112);r->used=le64(s+120);
    r->expected_members = le64(s + 136);
    if (!r->device || !r->generation || !r->total || !r->expected_members ||
        (r->expected_members == 1u && r->total > r->host.volume_bytes) ||
        r->used>r->total || r->sector < 4096 || r->total%r->sector || r->node < r->sector ||
        r->node > 65536 || r->device_bytes > r->host.volume_bytes ||
        (r->sector & (r->sector - 1)) || (r->node & (r->node - 1))) {
        rc = IFS_FS_CORRUPT;
        goto done;
    }
    if ((r->expected_members > 1u &&
         (!(r->host.capabilities & IFS_FS_HOST_MEMBERS) ||
          r->host.structure_bytes < IFS_FS_HOST_V2_MEMBERS_BYTES ||
          r->host.member_count != r->expected_members)) ||
        (r->expected_members == 1u && (r->host.capabilities & IFS_FS_HOST_MEMBERS))) {
        rc = IFS_FS_UNSUPPORTED;
        goto done;
    }
    /* Active tree logs need replay. Unsupported identity and layout features
     * cannot be inferred from a plausible CRC or the superblock signature. */
    if (le64(s + 96) || (le64(s + 56) & ~UINT64_C(1)) ||
        (le64(s + 188) & ~UINT64_C(0x77f)) || (le64(s + 180) & ~UINT64_C(11))) {
        rc = IFS_FS_UNSUPPORTED;
        goto done;
    }
    r->implicit_holes = (le64(s + 188) & UINT64_C(0x200)) != 0;
    memcpy(r->fsid, s + 32, 16);
    memcpy(r->metadata_uuid, metadata_identity(s), 16);
    /* Preserve only the label of the checksum-validated superblock. */
    memcpy(r->label,s+299u,sizeof(r->label));
    memcpy(r->device_uuid, s + 201 + 66, 16);
    if (memcmp(s + 201 + 82, r->metadata_uuid, 16)) {
        rc = IFS_FS_CORRUPT;
        goto done;
    }
    r->member_capacity = r->expected_members < 4u ? (size_t)r->expected_members : 4u;
    if (!r->member_capacity || r->member_capacity > SIZE_MAX / sizeof(*r->members)) {
        rc = IFS_FS_NO_MEMORY;
        goto done;
    }
    r->members = allocate(r, r->member_capacity * sizeof(*r->members));
    if (!r->members) {
        rc = IFS_FS_NO_MEMORY;
        goto done;
    }
    memset(r->members, 0, r->member_capacity * sizeof(*r->members));
    r->members[0].device = r->device;
    r->members[0].bytes = r->device_bytes;
    r->members[0].allocated = r->device_allocated;
    memcpy(r->members[0].uuid, r->device_uuid, 16);
    r->members[0].host = r->host;
    r->member_count = 1u;
    r->roots = (Tree){le64(s + 80), r->generation, 1, s[198]};
    Tree chunks = {le64(s + 88), le64(s + 164), 3, s[199]};
    uint32_t length = le32(s + 160), pos = 0;
    if (!length || length > 2048) {
        rc = IFS_FS_CORRUPT;
        goto done;
    }
    while (pos < length) {
        const uint8_t *k = s + 811 + pos, *p = k + KEY_SIZE;
        if (length - pos < KEY_SIZE + 48) {
            rc = IFS_FS_CORRUPT;
            goto done;
        }
        uint32_t bytes = 48 + 32u * le16(p + 44);
        if (bytes > length - pos - KEY_SIZE || !(le64(p + 24) & 2)) {
            rc = IFS_FS_CORRUPT;
            goto done;
        }
        rc = add_chunk(r, disk_key(k), p, bytes, NULL);
        if (rc != IFS_FS_OK)
            goto done;
        pos += KEY_SIZE + bytes;
    }
    rc = range(r, chunks, 256, CHUNK_ITEM, add_chunk, NULL);
    if (rc != IFS_FS_OK)
        goto done;
    Root root;
    rc = lookup_root(r, 4, &root);
    if (rc != IFS_FS_OK)
        goto done;
    rc = range(r, root.tree, 1, DEV_ITEM, add_device, NULL);
    if (rc != IFS_FS_OK)
        goto done;
    if (r->member_count != r->expected_members) {
        rc = IFS_FS_CORRUPT;
        goto done;
    }
    rc = lookup_root(r, 7, &root);
    if (rc != IFS_FS_OK)
        goto done;
    r->checksums = root.tree;
    if (le64(s + 180) & 2u) {
        if (!(le64(s + 180) & 1u)) { rc = IFS_FS_CORRUPT; goto done; }
        rc = lookup_root(r, 10, &root);
        if (rc != IFS_FS_OK)
            goto done;
        r->free_space = root.tree;
    }
    if (le64(s + 180) & 8u) {
        if (!(le64(s + 180) & 1u) || !r->implicit_holes) {
            rc = IFS_FS_CORRUPT;
            goto done;
        }
        rc = lookup_root(r, 11, &root);
        if (rc != IFS_FS_OK)
            goto done;
        r->block_groups = root.tree;
    }
    uint64_t fs_root = 5;
    if (le64(s + 188) & 2) { /* DEFAULT_SUBVOL: follow the recorded root-directory entry. */
        DirectorySearch d = {.match = "default", .length = 7};
        Key item = {le64(s + 128), DIR_ITEM, btrfs_name_hash((const uint8_t *)d.match, d.length)};
        rc = walk(r, r->roots, NULL, NULL, item, item, false, dir_item, &d);
        if (rc != IFS_FS_OK || !d.found || d.location.type != ROOT_ITEM) {
            if (rc == IFS_FS_OK)
                rc = IFS_FS_CORRUPT;
            goto done;
        }
        fs_root = d.location.id;
    }
    rc = lookup_root(r, fs_root, &root);
    if (rc != IFS_FS_OK)
        goto done;
    r->files = root.tree;
    r->root_inode = root.directory;
    Inode st;
    rc = inode(r, r->files, r->root_inode, &st);
    if (rc == IFS_FS_OK && (st.mode & 0170000u) != 0040000u)
        rc = IFS_FS_CORRUPT;
done:
    release(r, candidate);
    release(r, s);
    if (rc == IFS_FS_OK)
        *out = r;
    else
        btrfs_reader_close(r);
    return rc;
}
int btrfs_reader_info(BtrfsReader *r,IfsFsVolumeInfoV2 *out)
{
    if(!r || !out || out->structure_bytes<sizeof(*out))return IFS_FS_INVALID;
    *out=(IfsFsVolumeInfoV2){.structure_bytes=sizeof(*out),.variant=1u,
        .max_name_bytes=255u,.block_bytes=r->sector,.total_bytes=r->total,
        .free_bytes=r->used<=r->total?r->total-r->used:0u};
    if(r->used>r->total)return IFS_FS_CORRUPT;
    /* bytes_used counts tree and file extents. Subtracting it alone also
     * advertises reserved mirror stripes and unused system/metadata space.
     * On a single member return exactly the bytes available to the host
     * allocation map. Multi-device totals are not a single physical map. */
    if(r->member_count==1u && r->free_space.logical) {
        uint64_t cursor=0,available=0;
        while(cursor<r->host.volume_bytes) {
            IfsFsAllocationRangeV2 spans[64];uint32_t n=0;
            int rc=btrfs_reader_allocation(r,cursor,spans,64,&n);
            if(rc==IFS_FS_UNSUPPORTED)return IFS_FS_OK;
            if(rc!=IFS_FS_OK)return rc;
            if(!n)return IFS_FS_CORRUPT;
            for(uint32_t i=0;i<n;++i) {
                if(spans[i].physical_offset!=cursor || !spans[i].length ||
                   spans[i].length>r->host.volume_bytes-cursor)return IFS_FS_CORRUPT;
                if(spans[i].state==IFS_FS_SPACE_FREE)available+=spans[i].length;
                cursor+=spans[i].length;
            }
        }
        if(available>r->total)return IFS_FS_CORRUPT;
        out->free_bytes=available;
    }
    return IFS_FS_OK;
}
typedef struct {uint32_t skip;IfsFsSnapshotV2 *out;} SnapshotSearch;
static int snapshot_item(BtrfsReader *r,Key key,const uint8_t *p,uint32_t size,void *context)
{
    (void)r;SnapshotSearch *search=context;
    if(key.type!=ROOT_ITEM || key.id<256u || key.id>UINT64_MAX-255u)
        return IFS_FS_OK;
    /* Legacy root items end before generation_v2. A mismatch marks the
     * UUID/time extension stale after a write by an older implementation. */
    if(size<239u)return IFS_FS_CORRUPT;
    if(size==239u)return IFS_FS_OK;
    if(size<351u)return IFS_FS_CORRUPT;
    if(le64(p+239u)!=le64(p+160u))return IFS_FS_OK;
    uint8_t parent=0u;for(unsigned i=0u;i<16u;++i)parent|=p[263u+i];
    if(!parent || !le32(p+216u))return IFS_FS_OK;
    if(search->skip){--search->skip;return IFS_FS_OK;}
    int64_t created;int rc=inode_time(p+339u,&created);
    if(rc!=IFS_FS_OK || created<0)return IFS_FS_CORRUPT;
    *search->out=(IfsFsSnapshotV2){.id=key.id,.created_ns=(uint64_t)created};
    return STOP;
}
int btrfs_reader_snapshot(BtrfsReader *r,uint32_t index,IfsFsSnapshotV2 *out)
{
    if(!r || !out)return IFS_FS_INVALID;
    SnapshotSearch search={.skip=index,.out=out};
    int rc=walk(r,r->roots,NULL,NULL,(Key){256u,ROOT_ITEM,0u},
        (Key){UINT64_MAX-255u,ROOT_ITEM,UINT64_MAX},false,snapshot_item,&search);
    return rc==STOP?IFS_FS_OK:rc==IFS_FS_OK?IFS_FS_END:rc;
}
void btrfs_reader_close(BtrfsReader *r)
{
    if (!r)
        return;
    for (size_t i = 0; i < r->mappings; ++i)
        release(r, r->map[i].stripe);
    if (r->members) {
        for (size_t i = 0; i < r->member_count; ++i)
            if (r->members[i].owned)
                r->host.close_member(r->host.context, &r->members[i].host);
    }
    release(r, r->map);
    release(r, r->members);
    release(r, r);
}

bool btrfs_reader_stale(const BtrfsReader *r) { return r->stale; }
bool btrfs_reader_same_device(const BtrfsReader *a,const BtrfsReader *b)
{
    /* Every member has its own device UUID, but the filesystem UUID is shared
     * by the complete device set.  Mounting through a different member must
     * therefore still collide with an existing writer for the same volume. */
    return !memcmp(a->fsid,b->fsid,16);
}
#include "btrfs_transaction.h"
