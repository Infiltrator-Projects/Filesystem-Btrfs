/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copy-on-write transactions for private internal roots and level-one file,
 * checksum and UUID trees in native SINGLE, DUP, mirrored, striped and parity
 * metadata groups, with file payloads placed in the applicable data or mixed
 * group across the authenticated member-device set.
 * All edits are made to heap copies. Allocate replacement blocks from the
 * committed allocation trees, flush their contents, then publish the roots.
 */
#include "btrfs_leaf.h"
#include "btrfs_sha256.h"
#include "btrfs_encode.h"
#define BTRFS_NO_COMPRESS (UINT64_C(1)<<3)
#define BTRFS_COMPRESS (UINT64_C(1)<<11)
#define BTRFS_COMPRESSION_FLAGS (BTRFS_NO_COMPRESS|BTRFS_COMPRESS)
enum { TX_ROOT,TX_EXTENT,TX_FILE,TX_FREE,TX_CSUM,TX_UUID,TX_BLOCK,TX_COUNT };
typedef struct {
    BtrfsReader *r;
    Tree old[TX_COUNT];
    uint8_t *leaf[TX_COUNT], *super;
    const Mapping *chunk,*data_chunk;
    uint64_t fresh,data_fresh,data_kind,generation,now,used;
    unsigned trees;
    uint32_t data_bytes;
    uint8_t *data;
    const Mapping **groups;
    size_t group_count,group_capacity;
    bool snapshot, planning, compact_only;
    uint32_t file_capacity, old_count, child_count;
    uint8_t *old_index, *children;
    uint64_t children_at;
    uint32_t branch_capacity[TX_COUNT],branch_old_count[TX_COUNT];
    uint32_t branch_child_count[TX_COUNT],branch_child_capacity[TX_COUNT];
    uint8_t *branch_index[TX_COUNT],*branch_children[TX_COUNT];
    uint64_t branch_at[TX_COUNT],branch_reserved;
    uint8_t *chunk_leaf,*chunk_child;
    uint64_t chunk_address,chunk_child_address,resize_bytes;
} BtrfsTransaction;

static uint8_t *tx_find(uint8_t *leaf, Key key, uint32_t *size)
{
    uint32_t i=btrfs_slot_index(leaf,key.id,key.type,key.offset);
    if(i==le32(leaf+96))return NULL;
    uint8_t *slot=leaf+101+25*i;
    if(btrfs_slot_order(slot,key.id,key.type,key.offset))return NULL;
    *size=le32(slot+21);
    return leaf+101+le32(slot+17);
}
/* Subvolume ROOT_ITEM keys may carry their creation transaction in offset;
 * only the fixed internal trees are guaranteed to use offset zero. */
static uint8_t *tx_find_root(uint8_t *leaf,uint64_t id,Key *key,uint32_t *size)
{
    uint32_t index=btrfs_slot_index(leaf,id,ROOT_ITEM,0);
    uint32_t count=le32(leaf+96);uint8_t *match=NULL;Key found={0};
    while(index<count) {
        uint8_t *slot=leaf+101+25*index;Key candidate=disk_key(slot);
        if(candidate.id!=id || candidate.type!=ROOT_ITEM)break;
        match=slot;found=candidate;++index;
    }
    if(!match)return NULL;
    *size=le32(match+21);
    if(key)*key=found;
    return leaf+101+le32(match+17);
}
static uint8_t *tx_group_items(BtrfsTransaction *tx)
{
    return tx->old[TX_BLOCK].logical?tx->leaf[TX_BLOCK]:tx->leaf[TX_EXTENT];
}
static int tx_insert(BtrfsTransaction *tx,unsigned tree,Key key,uint32_t size,uint8_t **out)
{
    uint32_t capacity=tree==TX_FILE?tx->file_capacity:
        tx->branch_capacity[tree]?tx->branch_capacity[tree]:tx->r->node;
    if(size>tx->r->node-126)return IFS_FS_NO_SPACE;
    return btrfs_leaf_insert(tx->leaf[tree],capacity,key.id,key.type,key.offset,size,out);
}
static bool tx_skinny_metadata(const BtrfsTransaction *tx)
{
    return (le64(tx->super+188)&UINT64_C(256))!=0;
}
static Key tx_metadata_key(const BtrfsTransaction *tx,uint64_t at,uint8_t level)
{
    return tx_skinny_metadata(tx)?(Key){at,169,level}:
        (Key){at,168,tx->r->node};
}
static int tx_add_metadata_item(BtrfsTransaction *tx,uint64_t at,uint8_t level,
                                uint64_t owner,const uint8_t *block)
{
    Key key=tx_metadata_key(tx,at,level);uint8_t *item;
    uint32_t ref=tx_skinny_metadata(tx)?24u:42u;
    int rc=tx_insert(tx,TX_EXTENT,key,ref+9u,&item);
    if(rc!=IFS_FS_OK)return rc;
    infiltratr_store_le64(item,1);infiltratr_store_le64(item+8,tx->generation);
    infiltratr_store_le64(item+16,2);
    if(!tx_skinny_metadata(tx)) {
        Key first=le32(block+96)?disk_key(block+101):(Key){0};
        infiltratr_store_le64(item+24,first.id);item[32]=first.type;
        infiltratr_store_le64(item+33,first.offset);item[41]=level;
    }
    item[ref]=176;infiltratr_store_le64(item+ref+1,owner);
    return IFS_FS_OK;
}

/* Release exactly one metadata-tree reference. Tree roots use an ordinary
 * root-id reference; children may instead be owned through their old parent
 * block. Inline and external references have identical native semantics.
 * Retain the allocation until its final reference disappears. */
static int tx_drop_metadata_item(BtrfsTransaction *tx,Tree tree,const Key *first,
                                 uint64_t owner,uint64_t parent,bool *freed)
{
    uint8_t *leaf=tx->leaf[TX_EXTENT];
    Key allocation=tx_metadata_key(tx,tree.logical,tree.level);uint32_t size;
    uint8_t *item=tx_find(leaf,allocation,&size);
    uint32_t base=tx_skinny_metadata(tx)?24u:42u;
    if(!item || size<base || (size-base)%9u || !le64(item) ||
       le64(item+8)!=tree.generation || le64(item+16)!=2)return IFS_FS_UNSUPPORTED;
    if(!tx_skinny_metadata(tx)) {
        if(item[41]!=tree.level)return IFS_FS_CORRUPT;
        if(first && order(disk_key(item+24),*first))return IFS_FS_CORRUPT;
    }
    uint64_t references=0;uint32_t ordinary_inline=0,shared_inline=0;
    Key ordinary_external={0},shared_external={0};
    for(uint32_t pos=base;pos<size;pos+=9) {
        uint8_t type=item[pos];uint64_t value=le64(item+pos+1);
        if(type!=176 && type!=182)return IFS_FS_UNSUPPORTED;
        if(references==UINT64_MAX)return IFS_FS_CORRUPT;
        ++references;
        if(type==176 && value==owner) {
            if(ordinary_inline || ordinary_external.type)return IFS_FS_CORRUPT;
            ordinary_inline=pos;
        }
        if(type==182 && parent && value==parent) {
            if(shared_inline || shared_external.type)return IFS_FS_CORRUPT;
            shared_inline=pos;
        }
    }
    for(uint32_t i=0;i<le32(leaf+96);++i) {
        uint8_t *slot=leaf+101+25*i;Key key=disk_key(slot);
        if(key.id!=tree.logical || (key.type!=176 && key.type!=182))continue;
        if(le32(slot+21))return IFS_FS_UNSUPPORTED;
        if(references==UINT64_MAX)return IFS_FS_CORRUPT;
        ++references;
        if(key.type==176 && key.offset==owner) {
            if(ordinary_inline || ordinary_external.type)return IFS_FS_CORRUPT;
            ordinary_external=key;
        }
        if(key.type==182 && parent && key.offset==parent) {
            if(shared_inline || shared_external.type)return IFS_FS_CORRUPT;
            shared_external=key;
        }
    }
    if(references!=le64(item))return IFS_FS_UNSUPPORTED;
    bool shared=shared_inline || shared_external.type;
    uint32_t inline_ref=shared?shared_inline:ordinary_inline;
    Key external=shared?shared_external:ordinary_external;
    if(!inline_ref && !external.type)return IFS_FS_UNSUPPORTED;
    *freed=references==1;
    if(external.type)btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,
        external.id,external.type,external.offset));
    if(*freed) {
        btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,allocation.id,
            allocation.type,allocation.offset));
        return IFS_FS_OK;
    }
    if(inline_ref) {
        uint8_t *copy=allocate(tx->r,size-9);
        if(!copy)return IFS_FS_NO_MEMORY;
        memcpy(copy,item,inline_ref);
        memcpy(copy+inline_ref,item+inline_ref+9,size-inline_ref-9);
        infiltratr_store_le64(copy,references-1);
        btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,allocation.id,
            allocation.type,allocation.offset));
        int rc=tx_insert(tx,TX_EXTENT,allocation,size-9,&item);
        if(rc==IFS_FS_OK)memcpy(item,copy,size-9);
        release(tx->r,copy);return rc;
    }
    item=tx_find(leaf,allocation,&size);
    if(!item)return IFS_FS_CORRUPT;
    infiltratr_store_le64(item,references-1);
    return IFS_FS_OK;
}
static void tx_close(BtrfsTransaction *tx)
{
    for(unsigned i=0;i<TX_COUNT;++i)release(tx->r,tx->leaf[i]);
    release(tx->r,tx->super);
    release(tx->r,tx->data);
    release(tx->r,tx->chunk_leaf);
    release(tx->r,tx->chunk_child);
    release(tx->r,tx->old_index);release(tx->r,tx->children);
    for(unsigned i=0;i<TX_COUNT;++i) {
        release(tx->r,tx->branch_index[i]);release(tx->r,tx->branch_children[i]);
    }
    release(tx->r,tx->groups);
}
static const Mapping *tx_mapping(BtrfsReader *r,uint64_t logical,uint64_t bytes,uint64_t kind)
{
    for(size_t i=0;i<r->mappings;++i) {
        const Mapping *m=&r->map[i];
        if(logical>=m->logical && logical-m->logical<m->length &&
           bytes<=m->length-(logical-m->logical) && (m->flags&kind))return m;
    }
    return NULL;
}
static int tx_touch_group(BtrfsTransaction *tx,const Mapping *group)
{
    for(size_t i=0;i<tx->group_count;++i)if(tx->groups[i]==group)return IFS_FS_OK;
    if(tx->group_count==tx->group_capacity) {
        size_t capacity=tx->group_capacity?tx->group_capacity*2u:4u;
        if(capacity<tx->group_capacity || capacity>SIZE_MAX/sizeof(*tx->groups))
            return IFS_FS_NO_MEMORY;
        const Mapping **next=allocate(tx->r,capacity*sizeof(*next));
        if(!next)return IFS_FS_NO_MEMORY;
        if(tx->group_count)memcpy(next,tx->groups,tx->group_count*sizeof(*next));
        release(tx->r,tx->groups);tx->groups=next;tx->group_capacity=capacity;
    }
    tx->groups[tx->group_count++]=group;
    return IFS_FS_OK;
}
static int tx_group_delta(BtrfsTransaction *tx,const Mapping *group,uint64_t bytes,bool add)
{
    int rc=tx_touch_group(tx,group);
    if(rc!=IFS_FS_OK)return rc;
    uint32_t size;
    uint8_t *item=tx_find(tx_group_items(tx),
        (Key){group->logical,192,group->length},&size);
    if(!item || size!=24)return IFS_FS_CORRUPT;
    uint64_t used=le64(item);
    if(used>group->length || tx->used>tx->r->total ||
       (add && (bytes>group->length-used || bytes>tx->r->total-tx->used)) ||
       (!add && (bytes>used || bytes>tx->used)))return IFS_FS_CORRUPT;
    infiltratr_store_le64(item,add?used+bytes:used-bytes);
    tx->used=add?tx->used+bytes:tx->used-bytes;
    return IFS_FS_OK;
}
/* Keep the transaction's editable file records in key order. The disk
 * serializer below repartitions them into real nodes before publication. */
static int tx_collect_files(BtrfsTransaction *tx)
{
    BtrfsReader *r=tx->r;
    uint8_t *original=tx->leaf[TX_FILE];
    uint32_t children=tx->old[TX_FILE].level?le32(original+96):0;
    if(!children && tx->old[TX_FILE].level)return IFS_FS_CORRUPT;
    tx->file_capacity=(children+3u)*r->node;
    uint8_t *flat=allocate(r,tx->file_capacity);
    if(!flat)return IFS_FS_NO_MEMORY;
    memcpy(flat,original,101);flat[100]=0;infiltratr_store_le32(flat+96,0);
    int rc=IFS_FS_OK;
    for(uint32_t i=0;i<(children?children:1);++i) {
        uint8_t *source=original;
        uint32_t count=le32(original+96);
        if(children) {
            const uint8_t *slot=original+101+33*i;
            Key first=disk_key(slot),limit;
            Tree t={le64(slot+17),le64(slot+25),tx->old[TX_FILE].owner,0};
            if(t.generation>tx->old[TX_FILE].generation){rc=IFS_FS_CORRUPT;break;}
            if(i+1<children)limit=disk_key(slot+33);
            rc=load_node(r,t,&first,i+1<children?&limit:NULL,&source,&count);
            if(rc!=IFS_FS_OK)break;
            if(!filesystem_tree_owner(le64(source+88)))rc=IFS_FS_UNSUPPORTED;
        }
        for(uint32_t j=0;rc==IFS_FS_OK && j<count;++j) {
            uint8_t *slot=source+101+25*j,*dest;Key k=disk_key(slot);
            uint32_t bytes=le32(slot+21);
            rc=btrfs_leaf_insert(flat,tx->file_capacity,k.id,k.type,k.offset,bytes,&dest);
            if(rc==IFS_FS_OK)memcpy(dest,source+101+le32(slot+17),bytes);
        }
        if(children)release(r,source);
        if(rc!=IFS_FS_OK)break;
    }
    if(rc!=IFS_FS_OK){release(r,flat);return rc;}
    tx->leaf[TX_FILE]=flat;
    if(children){tx->old_index=original;tx->old_count=children;}
    else release(r,original);
    return IFS_FS_OK;
}

/* Load a level-zero or level-one filesystem tree into the same flat editable
 * record form used by live transactions. The caller owns the returned block. */
static int tx_flatten_tree(BtrfsReader *r,Tree tree,uint8_t **out,uint32_t *capacity)
{
    uint8_t *root=NULL;uint32_t children;
    int rc=load_node(r,tree,NULL,NULL,&root,&children);
    if(rc!=IFS_FS_OK)return rc;
    if(!tree.level) {
        if(r->node>UINT32_MAX/3u){release(r,root);return IFS_FS_NO_MEMORY;}
        uint32_t bytes=3u*r->node;uint8_t *flat=allocate(r,bytes);
        if(!flat){release(r,root);return IFS_FS_NO_MEMORY;}
        /* Rebase payload offsets to the enlarged leaf. Copying the old
         * offsets verbatim would strand all growth space above the data. */
        memset(flat,0,bytes);memcpy(flat,root,101);
        infiltratr_store_le32(flat+96,0);
        for(uint32_t i=0;i<children;++i) {
            const uint8_t *slot=root+101+25*i;Key k=disk_key(slot);
            uint8_t *dest;uint32_t n=le32(slot+21);
            rc=btrfs_leaf_insert(flat,bytes,k.id,k.type,k.offset,n,&dest);
            if(rc!=IFS_FS_OK){release(r,root);release(r,flat);return rc;}
            memcpy(dest,root+101+le32(slot+17),n);
        }
        release(r,root);
        *out=flat;*capacity=bytes;return IFS_FS_OK;
    }
    if(tree.level!=1 || !children){release(r,root);return IFS_FS_UNSUPPORTED;}
    if(children>UINT32_MAX/r->node-3u){release(r,root);return IFS_FS_NO_MEMORY;}
    uint32_t bytes=(children+3u)*r->node;
    uint8_t *flat=allocate(r,bytes);
    if(!flat){release(r,root);return IFS_FS_NO_MEMORY;}
    memset(flat,0,bytes);memcpy(flat,root,96);flat[100]=0;
    for(uint32_t i=0;i<children;++i) {
        uint8_t *slot=root+101+33*i,*leaf=NULL;Key first=disk_key(slot),limit;
        Tree branch={le64(slot+17),le64(slot+25),tree.owner,0};uint32_t count;
        if(i+1<children)limit=disk_key(slot+33);
        rc=load_node(r,branch,&first,i+1<children?&limit:NULL,&leaf,&count);
        if(rc==IFS_FS_OK && le64(leaf+88)!=tree.owner)rc=IFS_FS_CORRUPT;
        for(uint32_t j=0;rc==IFS_FS_OK && j<count;++j) {
            uint8_t *source=leaf+101+25*j,*dest;Key k=disk_key(source);
            uint32_t size=le32(source+21);
            rc=btrfs_leaf_insert(flat,bytes,k.id,k.type,k.offset,size,&dest);
            if(rc==IFS_FS_OK)memcpy(dest,leaf+101+le32(source+17),size);
        }
        release(r,leaf);
        if(rc!=IFS_FS_OK)break;
    }
    release(r,root);
    if(rc!=IFS_FS_OK){release(r,flat);return rc;}
    *out=flat;*capacity=bytes;return IFS_FS_OK;
}

static uint64_t tx_ref_hash(const uint8_t *ref)
{
    uint64_t high=(uint32_t)~btrfs_crc32c(ref,8);
    return (high<<31)^(uint32_t)~btrfs_crc32c(ref+8,16);
}

/* A shared data backreference names the leaf containing one or more file
 * extent items. Before replacing that leaf, convert each unaccounted item to
 * its stable root/inode/file-offset reference. This preserves foreign
 * snapshot and reflink ownership when the transaction republishes leaves at
 * new logical addresses. */
static int tx_normalize_shared_extent(BtrfsTransaction *tx,uint64_t owner,uint64_t parent,
                                      Key file,const uint8_t *extent,uint32_t occurrence)
{
    BtrfsReader *r=tx->r;
    if(!extent[20])return IFS_FS_OK;
    if(le64(extent+21)==0)return IFS_FS_OK;
    if(extent[20]>2 || le64(extent+37)>file.offset)return IFS_FS_UNSUPPORTED;
    uint64_t at=le64(extent+21),bytes=le64(extent+29),base=file.offset-le64(extent+37);
    Key allocation={at,168,bytes};uint32_t size;
    uint8_t *leaf=tx->leaf[TX_EXTENT],*item=tx_find(leaf,allocation,&size);
    if(!item || size<24 || le64(item+16)!=1 || !le64(item))return IFS_FS_UNSUPPORTED;
    uint64_t total=0,ordinary=0;uint32_t shared_inline=0;
    Key shared_external={0};
    for(uint32_t pos=24;pos<size;) {
        uint32_t count,span;
        if(item[pos]==178) {
            span=29;
            if(span>size-pos || !(count=le32(item+pos+25)))return IFS_FS_UNSUPPORTED;
            if(le64(item+pos+1)==owner &&
               le64(item+pos+9)==file.id && le64(item+pos+17)==base) {
                if(ordinary>UINT64_MAX-count)return IFS_FS_CORRUPT;
                ordinary+=count;
            }
        } else if(item[pos]==184) {
            span=13;
            if(span>size-pos || !(count=le32(item+pos+9)))return IFS_FS_UNSUPPORTED;
            if(le64(item+pos+1)==parent) {
                if(shared_inline || shared_external.type)return IFS_FS_CORRUPT;
                shared_inline=pos;
            }
        } else return IFS_FS_UNSUPPORTED;
        if(total>UINT64_MAX-count)return IFS_FS_CORRUPT;
        total+=count;pos+=span;
    }
    for(uint32_t i=0;i<le32(leaf+96);++i) {
        uint8_t *slot=leaf+101+25*i;Key key=disk_key(slot);
        if(key.id!=at || (key.type!=178 && key.type!=184))continue;
        uint32_t length=le32(slot+21),count;
        const uint8_t *ref=leaf+101+le32(slot+17);
        if(key.type==178) {
            if(length!=28 || !(count=le32(ref+24)))return IFS_FS_UNSUPPORTED;
            if(le64(ref)==owner && le64(ref+8)==file.id &&
               le64(ref+16)==base) {
                if(ordinary>UINT64_MAX-count)return IFS_FS_CORRUPT;
                ordinary+=count;
            }
        } else {
            if(length!=4 || !(count=le32(ref)))return IFS_FS_UNSUPPORTED;
            if(key.offset==parent) {
                if(shared_inline || shared_external.type)return IFS_FS_CORRUPT;
                shared_external=key;
            }
        }
        if(total>UINT64_MAX-count)return IFS_FS_CORRUPT;
        total+=count;
    }
    if(total!=le64(item))return IFS_FS_UNSUPPORTED;
    if(ordinary>=occurrence)return IFS_FS_OK;
    if(ordinary+1u!=occurrence || (!shared_inline && !shared_external.type))
        return IFS_FS_UNSUPPORTED;
    if(shared_inline) {
        uint32_t count=le32(item+shared_inline+9);
        if(count>1)infiltratr_store_le32(item+shared_inline+9,count-1);
        else {
            uint8_t *copy=allocate(r,size-13);
            if(!copy)return IFS_FS_NO_MEMORY;
            memcpy(copy,item,shared_inline);
            memcpy(copy+shared_inline,item+shared_inline+13,size-shared_inline-13);
            btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,allocation.id,
                                                   allocation.type,allocation.offset));
            int rc=tx_insert(tx,TX_EXTENT,allocation,size-13,&item);
            if(rc==IFS_FS_OK)memcpy(item,copy,size-13);
            release(r,copy);if(rc!=IFS_FS_OK)return rc;
        }
    } else {
        uint8_t *ref=tx_find(leaf,shared_external,&size);
        if(!ref || size!=4)return IFS_FS_CORRUPT;
        uint32_t count=le32(ref);
        if(count>1)infiltratr_store_le32(ref,count-1);
        else btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,shared_external.id,
            shared_external.type,shared_external.offset));
    }
    item=tx_find(leaf,allocation,&size);
    if(!item)return IFS_FS_CORRUPT;
    for(uint32_t pos=24;pos<size;) {
        uint32_t span=item[pos]==178?29u:item[pos]==184?13u:0u;
        if(!span || span>size-pos)return IFS_FS_CORRUPT;
        if(item[pos]==178 && le64(item+pos+1)==owner &&
           le64(item+pos+9)==file.id && le64(item+pos+17)==base) {
            uint32_t count=le32(item+pos+25);
            if(count==UINT32_MAX)return IFS_FS_NO_SPACE;
            infiltratr_store_le32(item+pos+25,count+1);return IFS_FS_OK;
        }
        pos+=span;
    }
    uint8_t ordinary_ref[28];
    infiltratr_store_le64(ordinary_ref,owner);
    infiltratr_store_le64(ordinary_ref+8,file.id);
    infiltratr_store_le64(ordinary_ref+16,base);infiltratr_store_le32(ordinary_ref+24,1);
    Key refkey={at,178,tx_ref_hash(ordinary_ref)};
    for(;;) {
        uint8_t *ref=tx_find(leaf,refkey,&size);
        if(!ref)break;
        if(size==28 && !memcmp(ref,ordinary_ref,24)) {
            uint32_t count=le32(ref+24);
            if(count==UINT32_MAX)return IFS_FS_NO_SPACE;
            infiltratr_store_le32(ref+24,count+1);return IFS_FS_OK;
        }
        if(refkey.offset==UINT64_MAX)return IFS_FS_NO_SPACE;
        ++refkey.offset;
    }
    uint8_t *ref;int rc=tx_insert(tx,TX_EXTENT,refkey,28,&ref);
    if(rc==IFS_FS_OK)memcpy(ref,ordinary_ref,28);
    return rc;
}

static int tx_normalize_shared_leaf(BtrfsTransaction *tx,uint64_t owner,uint64_t parent,
                                    const uint8_t *leaf,uint32_t count,const uint8_t *flat)
{
    for(uint32_t i=0;i<count;++i) {
        const uint8_t *slot=leaf+101+25*i;Key file=disk_key(slot);
        if(file.type!=EXTENT_DATA)continue;
        uint32_t bytes=le32(slot+21);const uint8_t *extent=leaf+101+le32(slot+17);
        if(bytes<21)return IFS_FS_CORRUPT;
        if(!extent[20] || (bytes==53 && !le64(extent+21)))continue;
        if(bytes!=53 || le64(extent+37)>file.offset)return IFS_FS_UNSUPPORTED;
        uint32_t occurrence=1;
        for(uint32_t j=0;j<le32(flat+96);++j) {
            const uint8_t *other_slot=flat+101+25*j;Key other=disk_key(other_slot);
            if(!order(other,file))break;
            if(other.type!=EXTENT_DATA || other.id!=file.id)continue;
            uint32_t other_bytes=le32(other_slot+21);
            const uint8_t *other_extent=flat+101+le32(other_slot+17);
            if(other_bytes==53 && le64(other_extent+21)==le64(extent+21) &&
               le64(other_extent+29)==le64(extent+29) &&
               le64(other_extent+37)<=other.offset &&
               other.offset-le64(other_extent+37)==file.offset-le64(extent+37))
                ++occurrence;
        }
        int rc=tx_normalize_shared_extent(tx,owner,parent,file,extent,occurrence);
        if(rc!=IFS_FS_OK)return rc;
    }
    return IFS_FS_OK;
}

static int tx_normalize_tree_backrefs(BtrfsTransaction *tx,Tree tree,const uint8_t *flat)
{
    BtrfsReader *r=tx->r;uint8_t *leaf=NULL;uint32_t count;int rc;
    uint8_t *index=NULL;uint32_t children;
    rc=load_node(r,tree,NULL,NULL,&index,&children);
    if(rc!=IFS_FS_OK)return rc;
    if(!tree.level) {
        rc=tx_normalize_shared_leaf(tx,tree.owner,tree.logical,index,children,flat);
        release(r,index);return rc;
    }
    if(tree.level!=1 || !children){release(r,index);return IFS_FS_UNSUPPORTED;}
    for(uint32_t i=0;i<children;++i) {
        uint8_t *slot=index+101+33*i;Key first=disk_key(slot),limit;
        Tree child={le64(slot+17),le64(slot+25),tree.owner,0};
        if(i+1<children)limit=disk_key(slot+33);
        rc=load_node(r,child,&first,i+1<children?&limit:NULL,&leaf,&count);
        if(rc==IFS_FS_OK)rc=tx_normalize_shared_leaf(tx,tree.owner,child.logical,
                                                      leaf,count,flat);
        release(r,leaf);leaf=NULL;
        if(rc!=IFS_FS_OK){release(r,index);return rc;}
    }
    release(r,index);return rc;
}

static int tx_normalize_shared_backrefs(BtrfsTransaction *tx)
{
    return tx_normalize_tree_backrefs(tx,tx->old[TX_FILE],tx->leaf[TX_FILE]);
}

/* The on-disk free-space tree records gaps between extents. The allocator
 * separately excludes superblock stripes (see block-group.c in the Linux
 * reference). On DUP the second physical copy may cross a mirror even when
 * the first is clear. Preserve the on-disk free counters and skip just the
 * reserved intervals in the logical run. Never project a linear offset onto
 * striped or parity layouts. For those retain whole-stripe exclusion. */
static int tx_safe_slot(const Mapping *m,uint64_t start,uint64_t available,
                        uint64_t bytes,uint64_t *out)
{
    static const uint64_t reserved[][2]={
        {0,UINT64_C(1)<<20},
        {UINT64_C(64)<<20,(UINT64_C(64)<<20)+65536},
        {UINT64_C(256)<<30,(UINT64_C(256)<<30)+65536}
    };
    if(!bytes || !m->stripes || !m->stripe || m->length>UINT64_MAX-m->logical ||
       start<m->logical || start-m->logical>m->length ||
       available>m->length-(start-m->logical))return IFS_FS_CORRUPT;
    const uint64_t end=start+available;
    const uint64_t profile=mapping_profile(m);
    const bool linear=profile==0 || profile==0x10 || profile==0x20 ||
                      profile==0x200 || profile==0x400;
    const uint64_t span=mapping_stripe_span(m);
    if(!span)return IFS_FS_CORRUPT;
    while(bytes<=end-start) {
        uint64_t next=start;
        for(unsigned i=0;i<m->stripes;++i) {
            uint64_t base=m->stripe[i].physical;
            if(span>UINT64_MAX-base)return IFS_FS_CORRUPT;
            uint64_t at=base+(linear?start-m->logical:0);
            uint64_t limit=at+(linear?bytes:span);
            for(unsigned j=0;j<sizeof(reserved)/sizeof(reserved[0]);++j) {
                if(at>=reserved[j][1] || limit<=reserved[j][0])continue;
                if(!linear)return IFS_FS_NO_SPACE;
                uint64_t skip=reserved[j][1]-at;
                if(skip>end-start)return IFS_FS_NO_SPACE;
                if(next<start+skip)next=start+skip;
            }
        }
        if(next==start){*out=start;return IFS_FS_OK;}
        start=next;
    }
    return IFS_FS_NO_SPACE;
}

static int tx_confirm_free(BtrfsTransaction *,const Mapping *,uint64_t,uint64_t);
static int tx_find_free(BtrfsTransaction *tx,const Mapping *chunk,uint64_t bytes,
                        uint64_t *logical)
{
    uint32_t size;
    uint8_t *info=tx_find(tx->leaf[TX_FREE],
        (Key){chunk->logical,198,chunk->length},&size);
    if(!info || size!=8)return IFS_FS_CORRUPT;
    if(le32(info+4)&~1u)return IFS_FS_UNSUPPORTED;
    const Stripe *primary=mapping_member(chunk,tx->r->device);
    if(!primary)return IFS_FS_CORRUPT;
    uint64_t cursor=primary->physical,end=cursor+chunk->length;
    while(cursor<end) {
        IfsFsAllocationRangeV2 spans[16];uint32_t count;
        int rc=btrfs_reader_allocation(tx->r,cursor,spans,16,&count);
        if(rc!=IFS_FS_OK)return rc;
        if(!count)return IFS_FS_CORRUPT;
        for(unsigned i=0;i<count;++i) {
            uint64_t base=spans[i].physical_offset;
            if(base>=end)return IFS_FS_NO_SPACE;
            if(base<primary->physical || !spans[i].length ||
               spans[i].length>UINT64_MAX-base || base+spans[i].length<=cursor)
                return IFS_FS_CORRUPT;
            cursor=base+spans[i].length;
            if(spans[i].state==IFS_FS_SPACE_FREE && spans[i].length>=bytes) {
                uint64_t at=chunk->logical+(base-primary->physical);
                rc=tx_safe_slot(chunk,at,(cursor<end?cursor:end)-base,bytes,logical);
                if(rc==IFS_FS_NO_SPACE)continue;
                if(rc!=IFS_FS_OK)return rc;
                return tx_confirm_free(tx,chunk,*logical,bytes);
            }
        }
    }
    return IFS_FS_NO_SPACE;
}

static int tx_confirm_free(BtrfsTransaction *tx,const Mapping *chunk,uint64_t at,uint64_t bytes)
{
    uint8_t *leaf=tx->leaf[TX_EXTENT];uint64_t end=at+bytes;
    if(!bytes || end<at || at<chunk->logical || end>chunk->logical+chunk->length)
        return IFS_FS_CORRUPT;
    for(unsigned i=0;i<le32(leaf+96);++i) {
        Key key=disk_key(leaf+101+25*i);uint64_t length;
        if(key.type!=168 && key.type!=169)continue;
        length=key.type==169?tx->r->node:key.offset;
        if(!length || length>UINT64_MAX-key.id)return IFS_FS_CORRUPT;
        if(at<key.id+length && key.id<end)return IFS_FS_CORRUPT;
    }
    return IFS_FS_OK;
}

static int tx_find_free_logical(BtrfsTransaction *tx,const Mapping *chunk,uint64_t bytes,
                                uint64_t *logical)
{
    BtrfsReader *r=tx->r;uint8_t *leaf=tx->leaf[TX_FREE];uint32_t size;
    uint8_t *info=tx_find(leaf,(Key){chunk->logical,198,chunk->length},&size);
    if(!info || size!=8 || !bytes || bytes%r->sector)return IFS_FS_CORRUPT;
    uint32_t flags=le32(info+4);if(flags&~1u)return IFS_FS_UNSUPPORTED;
    if(!(flags&1u)) {
        for(unsigned i=0;i<le32(leaf+96);++i) {
            Key key=disk_key(leaf+101+25*i);
            if(key.type!=199 || key.id<chunk->logical ||
               key.id>=chunk->logical+chunk->length)continue;
            if(!key.offset || key.id%r->sector || key.offset%r->sector ||
               key.offset>chunk->logical+chunk->length-key.id)return IFS_FS_CORRUPT;
            if(key.offset<bytes)continue;
            int rc=tx_safe_slot(chunk,key.id,key.offset,bytes,logical);
            if(rc==IFS_FS_NO_SPACE)continue;
            if(rc!=IFS_FS_OK)return rc;
            return tx_confirm_free(tx,chunk,*logical,bytes);
        }
        return IFS_FS_NO_SPACE;
    }
    uint64_t run=0u,start=0u,cursor=chunk->logical,end=cursor+chunk->length;
    for(unsigned i=0;i<le32(leaf+96);++i) {
        uint8_t *slot=leaf+101+25*i;Key key=disk_key(slot);
        if(key.type!=200 || key.id<chunk->logical || key.id>=end)continue;
        uint64_t sectors=key.offset/r->sector;
        if(key.id!=cursor || !key.offset || key.id%r->sector || key.offset%r->sector ||
           key.offset>end-key.id || sectors>UINT32_MAX*UINT64_C(8) ||
           le32(slot+21)!=(sectors+7u)/8u)return IFS_FS_CORRUPT;
        const uint8_t *bitmap=leaf+101+le32(slot+17);
        for(uint64_t bit=0;bit<sectors;++bit) {
            if(bitmap[bit/8u]&(uint8_t)(1u<<(bit%8u))) {
                if(!run)start=key.id+bit*r->sector;
                run+=r->sector;
                if(run>=bytes) {
                    int rc=tx_safe_slot(chunk,start+run-bytes,bytes,bytes,logical);
                    if(rc==IFS_FS_NO_SPACE)continue;
                    if(rc!=IFS_FS_OK)return rc;
                    return tx_confirm_free(tx,chunk,*logical,bytes);
                }
            } else run=0u;
        }
        cursor=key.id+key.offset;
    }
    return cursor==end?IFS_FS_NO_SPACE:IFS_FS_CORRUPT;
}

static int tx_open(BtrfsTransaction *tx,BtrfsReader *r,uint32_t data_bytes,bool change_csum)
{
    tx->r=r;
    tx->file_capacity=r->node;
    bool block_groups=r->block_groups.logical!=0;
    tx->trees=block_groups?TX_COUNT:tx->snapshot?TX_BLOCK:
        change_csum?TX_UUID:TX_CSUM;
    tx->used=r->used;
    tx->data_bytes=data_bytes;
    if(!tx->planning)
        for(size_t member=0;member<r->member_count;++member) {
            const IfsFsHostRuntimeV2 *host=&r->members[member].host;
            if((host->capabilities & IFS_FS_HOST_READ_ONLY) ||
               !(host->capabilities & IFS_FS_HOST_EXCLUSIVE) ||
               !(host->capabilities & IFS_FS_HOST_DURABLE) ||
               !host->write_at || !host->flush)return IFS_FS_ACCESS;
        }
    if((!tx->planning && !r->host.realtime_ns) || !r->free_space.logical ||
       !filesystem_tree_owner(r->files.owner) || r->generation==UINT64_MAX)return IFS_FS_UNSUPPORTED;
    tx->now=r->host.realtime_ns?r->host.realtime_ns(r->host.context):0;
    tx->generation=r->generation+1;
    tx->super=allocate(r,4096);
    if(!tx->super)return IFS_FS_NO_MEMORY;
    int rc=ifs_fs_host_read_bytes_v2(&r->host,65536,tx->super,4096);
    if(rc!=IFS_FS_OK)return rc;
    if(!mounted_super(r,tx->super,65536))return IFS_FS_BUSY;
    if(le64(tx->super+188)&~UINT64_C(0x77f))
        return IFS_FS_UNSUPPORTED;
    uint64_t errors;
    rc=btrfs_reader_check_superblocks(r,&errors);
    if(rc!=IFS_FS_OK || errors)return rc==IFS_FS_OK?IFS_FS_CORRUPT:rc;
    rc=verify_device_allocations(r);
    if(rc!=IFS_FS_OK)return rc;
    Root extent;
    rc=lookup_root(r,2,&extent);
    if(rc!=IFS_FS_OK)return rc;
    tx->old[TX_ROOT]=r->roots; tx->old[TX_EXTENT]=extent.tree;
    tx->old[TX_FILE]=r->files; tx->old[TX_FREE]=r->free_space; tx->old[TX_CSUM]=r->checksums;
    /* UUID trees are optional on valid volumes. Snapshot identity changes
     * require one; block-group-tree transactions otherwise leave its slot
     * inactive while still publishing the block-group participant. */
    if(tx->snapshot || block_groups) {
        Root uuid;
        rc=lookup_root(r,9,&uuid);
        if(rc==IFS_FS_OK)tx->old[TX_UUID]=uuid.tree;
        else if(tx->snapshot || rc!=IFS_FS_NOT_FOUND)return rc;
    }
    if(block_groups)tx->old[TX_BLOCK]=r->block_groups;
    for(unsigned i=0;i<tx->trees;++i) {
        if(!tx->old[i].logical)continue;
        if(tx->old[i].level && ((i!=TX_ROOT && i!=TX_FILE &&
           i!=TX_CSUM && i!=TX_UUID) ||
           tx->old[i].level!=1 || tx->compact_only))return IFS_FS_UNSUPPORTED;
        uint32_t n;
        if((i==TX_ROOT || i==TX_CSUM || i==TX_UUID) && tx->old[i].level==1) {
            rc=load_node(r,tx->old[i],NULL,NULL,&tx->branch_index[i],
                         &tx->branch_old_count[i]);
            if(rc==IFS_FS_OK && !tx->branch_old_count[i])rc=IFS_FS_CORRUPT;
            if(rc==IFS_FS_OK)rc=tx_flatten_tree(r,tx->old[i],&tx->leaf[i],
                                                &tx->branch_capacity[i]);
            if(rc==IFS_FS_OK) {
                tx->branch_child_capacity[i]=tx->branch_capacity[i]/r->node;
                tx->branch_reserved+=tx->branch_child_capacity[i];
            }
        } else if(i==TX_CSUM && !tx->compact_only && change_csum) {
            /* A fresh checksum root starts life as a leaf too. Reserve
             * private children before allocating data, even on first split. */
            rc=tx_flatten_tree(r,tx->old[i],&tx->leaf[i],&tx->branch_capacity[i]);
            if(rc==IFS_FS_OK) {
                tx->branch_child_capacity[i]=tx->branch_capacity[i]/r->node;
                tx->branch_reserved+=tx->branch_child_capacity[i];
            }
        } else rc=load_node(r,tx->old[i],NULL,NULL,&tx->leaf[i],&n);
        if(rc!=IFS_FS_OK)return rc;
    }
    if(!tx->compact_only) {
        rc=tx_collect_files(tx);
        if(rc!=IFS_FS_OK)return rc;
        rc=tx_normalize_shared_backrefs(tx);
        if(rc!=IFS_FS_OK)return rc;
    }
    uint8_t *roots=tx->leaf[TX_ROOT];
    for(unsigned i=0;i<le32(roots+96);++i) {
        Key k=disk_key(roots+101+25*i);
        if(k.type!=ROOT_ITEM)continue;
        /* Quotas, relocation in progress and shared subvolumes require
         * extra transaction participants. Decline before reserving space. */
        if(k.id!=2 && k.id!=4 && k.id!=5 && k.id!=7 && k.id!=9 && k.id!=10 && k.id!=11 &&
           k.id!=UINT64_MAX-8 && !filesystem_tree_owner(k.id))return IFS_FS_UNSUPPORTED;
    }
    int placement=IFS_FS_UNSUPPORTED;
    for(size_t i=0;i<r->mappings;++i) {
        const Mapping *m=&r->map[i];
        uint64_t type=m->flags&UINT64_C(7);
        uint64_t profile=mapping_profile(m);
        bool linear=profile==0u || profile==UINT64_C(0x10) ||
            profile==UINT64_C(0x20) || profile==UINT64_C(0x200) ||
            profile==UINT64_C(0x400);
        bool parity=profile==UINT64_C(0x80) || profile==UINT64_C(0x100);
        const Stripe *primary=mapping_member(m,r->device);
        if((type!=4u && type!=5u) || (!linear && !parity) || !primary ||
           m->logical<65536 || primary->physical<(UINT64_C(1)<<20))continue;
        uint64_t metadata=(tx->trees+tx->branch_reserved)*r->node;
        bool colocate=data_bytes && (tx->snapshot || type==5u);
        if(colocate && data_bytes>UINT64_MAX-metadata)return IFS_FS_NO_SPACE;
        /* The public allocation map deliberately marks an unused
         * metadata-only address RESERVED. Resolve it from the private
         * free-space tree and cross-check it against live extents. */
        placement=(parity || type==4u)?
            tx_find_free_logical(tx,m,metadata+(colocate?data_bytes:0u),&tx->fresh):
            tx_find_free(tx,m,metadata+(colocate?data_bytes:0u),&tx->fresh);
        if(placement==IFS_FS_OK) {
            tx->chunk=m;
            uint64_t branch=tx->fresh+tx->trees*(uint64_t)r->node;
            for(unsigned tree=0;tree<tx->trees;++tree) {
                if(!tx->branch_child_capacity[tree])continue;
                tx->branch_at[tree]=branch;
                branch+=tx->branch_child_capacity[tree]*(uint64_t)r->node;
            }
            if(colocate) {
                tx->data_chunk=m;tx->data_fresh=tx->fresh+metadata;
            }
            break;
        }
        if(placement!=IFS_FS_NO_SPACE)return placement;
    }
    if(!tx->chunk)return placement;
    rc=tx_touch_group(tx,tx->chunk);
    if(rc!=IFS_FS_OK)return rc;
    uint32_t bytes;
    uint8_t *item=tx_find_root(roots,r->files.owner,NULL,&bytes);
    if(!item || bytes<439)return IFS_FS_UNSUPPORTED;
    if(le64(item+208)&1)return IFS_FS_ACCESS;
    tx->data_kind=tx->snapshot?4u:1u;
    if(!data_bytes) {
        tx->data_chunk=tx->chunk;
        tx->data_fresh=tx->fresh+(tx->trees+tx->branch_reserved)*r->node;
    } else if(!tx->data_chunk) {
        placement=IFS_FS_UNSUPPORTED;
        for(size_t i=0;i<r->mappings;++i) {
            const Mapping *m=&r->map[i];uint64_t type=m->flags&UINT64_C(7);
            uint64_t profile=mapping_profile(m);
            bool linear=profile==0u || profile==UINT64_C(0x10) ||
                profile==UINT64_C(0x20) || profile==UINT64_C(0x200) ||
                profile==UINT64_C(0x400);
            bool parity=profile==UINT64_C(0x80) || profile==UINT64_C(0x100);
            const Stripe *primary=mapping_member(m,r->device);
            if((type!=1u && type!=5u) || (!linear && !parity) || !primary ||
               m->logical<65536 || primary->physical<(UINT64_C(1)<<20))continue;
            placement=parity?tx_find_free_logical(tx,m,data_bytes,&tx->data_fresh):
                tx_find_free(tx,m,data_bytes,&tx->data_fresh);
            if(placement==IFS_FS_OK){tx->data_chunk=m;break;}
            if(placement!=IFS_FS_NO_SPACE)return placement;
        }
        if(!tx->data_chunk)return placement;
    }
    return IFS_FS_OK;
}

static int tx_move_roots(BtrfsTransaction *tx,unsigned begin,unsigned end)
{
    BtrfsReader *r=tx->r;
    if(end>tx->trees)end=tx->trees;
    for(unsigned i=begin;i<end;++i) {
        if(!tx->old[i].logical)continue;
        uint64_t at=tx->fresh+i*(uint64_t)r->node;
        Tree old=tx->old[i];
        uint32_t size;bool freed;
        /* These blocks already contain transaction edits, so their former
         * non-skinny first key is intentionally not revalidated. */
        int rc=tx_drop_metadata_item(tx,old,NULL,old.owner,0,&freed);
        uint64_t header_owner=le64(tx->leaf[i]+88);
        bool valid_owner=header_owner==old.owner ||
            (i==TX_FILE && filesystem_tree_owner(header_owner));
        if(rc!=IFS_FS_OK || !valid_owner)
            return rc==IFS_FS_OK?IFS_FS_UNSUPPORTED:rc;
        const Mapping *old_group=tx_mapping(r,old.logical,r->node,4u);
        if(!old_group)return IFS_FS_UNSUPPORTED;
        if(i==TX_FILE)infiltratr_store_le64(tx->leaf[i]+88,old.owner);
        rc=tx_add_metadata_item(tx,at,tx->leaf[i][100],old.owner,tx->leaf[i]);
        if(rc!=IFS_FS_OK)return rc;
        if(i!=TX_ROOT) {
            uint8_t *item=i==TX_FILE?
                tx_find_root(tx->leaf[TX_ROOT],old.owner,NULL,&size):
                tx_find(tx->leaf[TX_ROOT],(Key){old.owner,ROOT_ITEM,0},&size);
            if(!item || size<439 || le64(item+176)!=old.logical)return IFS_FS_CORRUPT;
            infiltratr_store_le64(item+160,tx->generation);
            infiltratr_store_le64(item+239,tx->generation);
            infiltratr_store_le64(item+176,at);
            item[238]=tx->leaf[i][100];
            if(i==TX_FILE) {
                infiltratr_store_le64(item+192,(tx->child_count+1u)*(uint64_t)r->node);
                infiltratr_store_le64(item+295,tx->generation);
                infiltratr_store_le64(item+327,tx->now/1000000000);
                infiltratr_store_le32(item+335,(uint32_t)(tx->now%1000000000));
            } else if(tx->branch_capacity[i])infiltratr_store_le64(item+192,
                (tx->branch_child_count[i]+1u)*(uint64_t)r->node);
        }
        infiltratr_store_le64(tx->leaf[i]+48,at);
        infiltratr_store_le64(tx->leaf[i]+80,tx->generation);
        rc=freed?tx_group_delta(tx,old_group,r->node,false):IFS_FS_OK;
        if(rc==IFS_FS_OK)rc=tx_group_delta(tx,tx->chunk,r->node,true);
        if(rc!=IFS_FS_OK)return rc;
    }
    /* Moving later roots can remove an old extent item which preceded the
     * new extent-tree record. Refresh its non-skinny tree-block first key
     * after every extent-leaf edit is complete. */
    if(!tx_skinny_metadata(tx)) {
        uint32_t size;uint64_t at=tx->fresh+TX_EXTENT*(uint64_t)r->node;
        Key key=tx_metadata_key(tx,at,tx->leaf[TX_EXTENT][100]);
        uint8_t *item=tx_find(tx->leaf[TX_EXTENT],key,&size);
        if(!item || size!=51 || !le32(tx->leaf[TX_EXTENT]+96))return IFS_FS_CORRUPT;
        Key first=disk_key(tx->leaf[TX_EXTENT]+101);
        infiltratr_store_le64(item+24,first.id);item[32]=first.type;
        infiltratr_store_le64(item+33,first.offset);
    }
    return IFS_FS_OK;
}

/* Mark one free run in the group's existing bitmap items. Bitmap keys divide
 * the complete block group into sector-indexed, little-endian bit ranges. */
static int tx_bitmap_free_run(BtrfsTransaction *tx,const Mapping *group,
                              uint64_t at,uint64_t bytes)
{
    BtrfsReader *r=tx->r;uint8_t *leaf=tx->leaf[TX_FREE];
    uint64_t stop=at+bytes;
    if(!bytes || at%r->sector || bytes%r->sector || stop<at ||
       at<group->logical || stop>group->logical+group->length)return IFS_FS_CORRUPT;
    for(unsigned i=0;i<le32(leaf+96) && at<stop;++i) {
        uint8_t *slot=leaf+101+25*i;Key k=disk_key(slot);
        if(k.type!=200)continue;
        if(!k.offset || k.offset>UINT64_MAX-k.id)return IFS_FS_CORRUPT;
        if(k.id>=stop || k.id+k.offset<=at)continue;
        if(k.id%r->sector || k.offset%r->sector ||
           k.id<group->logical || k.id>group->logical+group->length ||
           k.offset>group->logical+group->length-k.id)return IFS_FS_CORRUPT;
        uint64_t sectors=k.offset/r->sector;
        uint32_t size=le32(slot+21);
        if(sectors>UINT32_MAX*UINT64_C(8) || size!=(sectors+7u)/8u)
            return IFS_FS_CORRUPT;
        uint8_t *bitmap=leaf+101+le32(slot+17);
        uint64_t first=at>k.id?(at-k.id)/r->sector:0;
        uint64_t last=stop<k.id+k.offset?(stop-k.id)/r->sector:sectors;
        for(uint64_t bit=first;bit<last;++bit)
            bitmap[bit/8u]|=(uint8_t)(1u<<(bit%8u));
    }
    return IFS_FS_OK;
}

/* Rebuild only this group's native free-space representation from its complete
 * edited allocation leaf. Extent-form groups receive extent keys; bitmap-form
 * groups retain their on-disk bitmap partition and have their bits regenerated.
 * Ownership and used-byte totals do not change while replacing private leaves. */
static int tx_group_free_runs(BtrfsTransaction *tx,const Mapping *group)
{
    uint8_t *free_leaf=tx->leaf[TX_FREE],*extents=tx->leaf[TX_EXTENT];
    uint64_t start=group->logical,end=start+group->length,cursor=start;
    uint32_t size;
    uint8_t *info=tx_find(free_leaf,(Key){start,198,group->length},&size);
    if(!info || size!=8)return IFS_FS_CORRUPT;
    uint32_t flags=le32(info+4);
    if(flags&~1u)return IFS_FS_UNSUPPORTED;
    bool bitmaps=(flags&1u)!=0;
    uint64_t bitmap_cursor=start;
    for(unsigned i=0;i<le32(free_leaf+96);++i) {
        uint8_t *slot=free_leaf+101+25*i;Key k=disk_key(slot);
        if(k.id<start || k.id>=end)continue;
        if(k.type==198) {
            if(k.id!=start || k.offset!=group->length)return IFS_FS_CORRUPT;
            continue;
        }
        if(k.type!=(bitmaps?200:199))return IFS_FS_CORRUPT;
        if(bitmaps) {
            uint64_t sectors=k.offset/tx->r->sector;
            if(k.id!=bitmap_cursor || !k.offset || k.id%tx->r->sector ||
               k.offset%tx->r->sector || k.offset>end-k.id ||
               sectors>UINT32_MAX*UINT64_C(8) ||
               le32(slot+21)!=(sectors+7u)/8u)return IFS_FS_CORRUPT;
            memset(free_leaf+101+le32(slot+17),0,le32(slot+21));
            bitmap_cursor=k.id+k.offset;
        }
    }
    if(bitmaps && bitmap_cursor!=end)return IFS_FS_CORRUPT;
    if(!bitmaps) {
        for(unsigned i=le32(free_leaf+96);i>0;--i) {
            Key k=disk_key(free_leaf+101+25*(i-1));
            if(k.id>=start && k.id<end && k.type==199)btrfs_leaf_remove(free_leaf,i-1);
        }
    }
    uint32_t runs=0;
    for(unsigned i=0;i<=le32(extents+96);++i) {
        uint64_t next=end,length=0;
        if(i<le32(extents+96)) {
            Key k=disk_key(extents+101+25*i);
            if(k.id<start || k.id>=end || (k.type!=168 && k.type!=169))continue;
            next=k.id;length=k.type==169?tx->r->node:k.offset;
        }
        if(next<cursor || length>end-next)return IFS_FS_CORRUPT;
        if(next>cursor) {
            int rc;
            if(bitmaps)rc=tx_bitmap_free_run(tx,group,cursor,next-cursor);
            else {
                uint8_t *empty;
                rc=tx_insert(tx,TX_FREE,(Key){cursor,199,next-cursor},0,&empty);
            }
            if(rc!=IFS_FS_OK)return rc;
            ++runs;
        }
        cursor=next+length;
    }
    info=tx_find(free_leaf,(Key){start,198,group->length},&size);
    if(!info || size!=8)return IFS_FS_CORRUPT;
    infiltratr_store_le32(info,runs);
    return IFS_FS_OK;
}

/* Flattening a level-one auxiliary tree lets its edits use the same key
 * operations as a leaf. Repack those records into private children, replace
 * every child metadata reference, and leave the root ready for tx_move_roots.
 * The reservation includes three growth leaves beyond the committed fanout. */
static int tx_pack_indexed_tree(BtrfsTransaction *tx,unsigned tree)
{
    if(!tx->branch_capacity[tree])return IFS_FS_OK;
    BtrfsReader *r=tx->r;uint8_t *flat=tx->leaf[tree];
    uint32_t count=le32(flat+96),pages=1,used=101;
    for(uint32_t i=0;i<count;++i) {
        uint32_t bytes=le32(flat+101+25*i+21);
        if(bytes>r->node-126)return IFS_FS_NO_SPACE;
        if(bytes+25>r->node-used){++pages;used=101;}
        used+=bytes+25;
    }
    if(pages>tx->branch_child_capacity[tree] ||
       (pages>1 && pages>(r->node-101)/33))
        return IFS_FS_NO_SPACE;
    size_t total=(size_t)pages*r->node;
    uint8_t *blocks=allocate(r,total);
    if(!blocks)return IFS_FS_NO_MEMORY;
    memset(blocks,0,total);
    for(uint32_t i=0;i<pages;++i) {
        uint8_t *block=blocks+(size_t)i*r->node;
        memcpy(block,flat,96);block[100]=0;infiltratr_store_le32(block+96,0);
        infiltratr_store_le64(block+80,tx->generation);
        infiltratr_store_le64(block+88,tx->old[tree].owner);
        if(pages>1)infiltratr_store_le64(block+48,
            tx->branch_at[tree]+(uint64_t)i*r->node);
    }
    uint32_t page=0;used=101;
    for(uint32_t i=0;i<count;++i) {
        uint8_t *slot=flat+101+25*i,*dest;Key key=disk_key(slot);
        uint32_t bytes=le32(slot+21);
        if(bytes+25>r->node-used){++page;used=101;}
        int rc=btrfs_leaf_insert(blocks+(size_t)page*r->node,r->node,
            key.id,key.type,key.offset,bytes,&dest);
        if(rc!=IFS_FS_OK){release(r,blocks);return rc;}
        memcpy(dest,flat+101+le32(slot+17),bytes);used+=bytes+25;
    }
    uint8_t *root=blocks;
    if(pages>1) {
        root=allocate(r,r->node);
        if(!root){release(r,blocks);return IFS_FS_NO_MEMORY;}
        memset(root,0,r->node);memcpy(root,flat,96);root[100]=1;
        infiltratr_store_le32(root+96,pages);
        infiltratr_store_le64(root+80,tx->generation);
        infiltratr_store_le64(root+88,tx->old[tree].owner);
        for(uint32_t i=0;i<pages;++i) {
            uint8_t *block=blocks+(size_t)i*r->node,*slot=root+101+33*i;
            memcpy(slot,block+101,17);
            infiltratr_store_le64(slot+17,le64(block+48));
            infiltratr_store_le64(slot+25,tx->generation);
        }
    }
    int rc=IFS_FS_OK;
    for(uint32_t i=0;i<tx->branch_old_count[tree] && rc==IFS_FS_OK;++i) {
        uint8_t *slot=tx->branch_index[tree]+101+33*i;
        Key first=disk_key(slot);bool freed;
        Tree old={le64(slot+17),le64(slot+25),tx->old[tree].owner,0};
        const Mapping *group=tx_mapping(r,old.logical,r->node,4u);
        if(!group){rc=IFS_FS_UNSUPPORTED;break;}
        rc=tx_drop_metadata_item(tx,old,&first,old.owner,tx->old[tree].logical,&freed);
        if(rc==IFS_FS_OK && freed)rc=tx_group_delta(tx,group,r->node,false);
    }
    for(uint32_t i=0;i<(pages>1?pages:0) && rc==IFS_FS_OK;++i) {
        uint8_t *block=blocks+(size_t)i*r->node;
        rc=tx_add_metadata_item(tx,le64(block+48),0,tx->old[tree].owner,block);
        if(rc==IFS_FS_OK)rc=tx_group_delta(tx,tx->chunk,r->node,true);
    }
    if(rc!=IFS_FS_OK) {
        if(root!=blocks)release(r,root);
        release(r,blocks);return rc;
    }
    release(r,flat);tx->leaf[tree]=root;
    if(root!=blocks) {
        tx->branch_children[tree]=blocks;tx->branch_child_count[tree]=pages;
    }
    return IFS_FS_OK;
}

#include "btrfs_file_tree.h"

static int tx_write_parity(BtrfsTransaction *tx,const Mapping *mapping,uint64_t logical,
                           uint32_t bytes,const uint8_t *data)
{
    BtrfsReader *r=tx->r;uint64_t profile=mapping_profile(mapping);
    unsigned parity=profile==UINT64_C(0x100)?2u:1u;
    unsigned data_stripes=mapping->stripes-parity;
    while(bytes) {
        uint64_t delta=logical-mapping->logical;
        uint64_t stripe_number=delta/mapping->stripe_length;
        uint64_t full=stripe_number/data_stripes;
        uint64_t inside=delta%mapping->stripe_length;
        unsigned data_index=(unsigned)(stripe_number%data_stripes);
        unsigned data_stripe=(unsigned)((full+data_index)%mapping->stripes);
        unsigned p_stripe=(unsigned)((full+data_stripes)%mapping->stripes);
        unsigned q_stripe=(p_stripe+1u)%mapping->stripes;
        uint32_t amount=bytes;
        if(amount>mapping->stripe_length-inside)
            amount=(uint32_t)(mapping->stripe_length-inside);
        size_t allocation=(size_t)amount*3u;
        if(!data_stripes || (amount && allocation/3u!=amount))return IFS_FS_CORRUPT;
        uint8_t *memory=allocate(r,allocation);
        if(!memory)return IFS_FS_NO_MEMORY;
        uint8_t *old=memory,*p=old+amount,*q=p+amount;
        uint64_t physical_delta=full*mapping->stripe_length+inside;
        int rc=ifs_fs_host_read_bytes_v2(
            &r->members[mapping->stripe[data_stripe].member].host,
            mapping->stripe[data_stripe].physical+physical_delta,old,amount);
        if(rc==IFS_FS_IO_ERROR)
            rc=parity_recover(r,mapping,logical,old,amount,false);
        if(rc==IFS_FS_OK)rc=ifs_fs_host_read_bytes_v2(
            &r->members[mapping->stripe[p_stripe].member].host,
            mapping->stripe[p_stripe].physical+physical_delta,p,amount);
        if(rc==IFS_FS_OK && parity==2u)rc=ifs_fs_host_read_bytes_v2(
            &r->members[mapping->stripe[q_stripe].member].host,
            mapping->stripe[q_stripe].physical+physical_delta,q,amount);
        if(rc!=IFS_FS_OK){release(r,memory);return rc;}
        uint8_t coefficient=raid6_power(2u,data_stripes-1u-data_index);
        for(uint32_t i=0;i<amount;++i) {
            uint8_t change=old[i]^data[i];p[i]^=change;
            if(parity==2u)q[i]^=raid6_multiply(change,coefficient);
        }
        /* RAID56 parity and its data sector form one native update unit.
         * Fence the mounted session before the first member write: an I/O
         * failure can leave a write-hole even though roots remain unpublished. */
        r->stale=true;
        rc=ifs_fs_host_write_bytes_v2(
            &r->members[mapping->stripe[data_stripe].member].host,
            mapping->stripe[data_stripe].physical+physical_delta,data,amount);
        if(rc==IFS_FS_OK)rc=ifs_fs_host_write_bytes_v2(
            &r->members[mapping->stripe[p_stripe].member].host,
            mapping->stripe[p_stripe].physical+physical_delta,p,amount);
        if(rc==IFS_FS_OK && parity==2u)rc=ifs_fs_host_write_bytes_v2(
            &r->members[mapping->stripe[q_stripe].member].host,
            mapping->stripe[q_stripe].physical+physical_delta,q,amount);
        release(r,memory);if(rc!=IFS_FS_OK)return rc;
        logical+=amount;data+=amount;bytes-=amount;
    }
    return IFS_FS_OK;
}

/* A transaction is not durable until every native replica or parity stripe
 * of each newly reachable logical block is written before root publication. */
static int tx_write_logical(BtrfsTransaction *tx,uint64_t logical,uint32_t bytes,
                            uint64_t kind,const void *data)
{
    const Mapping *mapping=mapping_at(tx->r,logical,bytes);
    if(!mapping || !(mapping->flags&kind))return IFS_FS_CORRUPT;
    uint64_t safe;
    if(tx_safe_slot(mapping,logical,bytes,bytes,&safe)!=IFS_FS_OK || safe!=logical)
        return IFS_FS_CORRUPT;
    uint64_t profile=mapping_profile(mapping);
    if(profile==UINT64_C(0x80) || profile==UINT64_C(0x100))
        return tx_write_parity(tx,mapping,logical,bytes,data);
    unsigned written=0;
    for(unsigned copy=0;;++copy) {
        IfsFsHostRuntimeV2 *host;
        uint64_t physical;
        int rc=physical_copy(tx->r,logical,bytes,kind,copy,&host,&physical,NULL);
        if(rc==IFS_FS_NOT_FOUND)break;
        if(rc!=IFS_FS_OK)return rc;
        rc=ifs_fs_host_write_bytes_v2(host,physical,data,bytes);
        if(rc!=IFS_FS_OK)return rc;
        ++written;
    }
    return written?IFS_FS_OK:IFS_FS_CORRUPT;
}

static int tx_publish(BtrfsTransaction *tx)
{
    BtrfsReader *r=tx->r;
    int rc=tx_pack_indexed_tree(tx,TX_CSUM);
    if(rc==IFS_FS_OK)rc=tx_pack_indexed_tree(tx,TX_UUID);
    if(rc==IFS_FS_OK)rc=tx_pack_files(tx);
    if(rc==IFS_FS_OK && tx->branch_index[TX_ROOT]) {
        rc=tx_move_roots(tx,1,tx->trees);
        if(rc==IFS_FS_OK)rc=tx_pack_indexed_tree(tx,TX_ROOT);
        if(rc==IFS_FS_OK)rc=tx_move_roots(tx,0,1);
    } else if(rc==IFS_FS_OK)rc=tx_move_roots(tx,0,tx->trees);
    for(size_t i=0;rc==IFS_FS_OK && i<tx->group_count;++i)
        rc=tx_group_free_runs(tx,tx->groups[i]);
    if(rc!=IFS_FS_OK || tx->planning)return rc;
    if(tx->child_count) {
        rc=tx_write_logical(tx,tx->children_at,tx->child_count*r->node,4,tx->children);
        if(rc!=IFS_FS_OK)return rc;
    }
    for(unsigned tree=0;tree<tx->trees;++tree) {
        if(!tx->branch_child_count[tree])continue;
        for(uint32_t i=0;i<tx->branch_child_count[tree];++i)
            btrfs_block_digest(r->checksum_type,
                tx->branch_children[tree]+(size_t)i*r->node,r->node);
        rc=tx_write_logical(tx,tx->branch_at[tree],
            tx->branch_child_count[tree]*r->node,4,tx->branch_children[tree]);
        if(rc!=IFS_FS_OK)return rc;
    }
    if(tx->chunk_leaf) {
        if(tx->chunk_child) {
            btrfs_block_digest(r->checksum_type,tx->chunk_child,r->node);
            rc=tx_write_logical(tx,tx->chunk_child_address,r->node,2,tx->chunk_child);
            if(rc!=IFS_FS_OK)return rc;
        }
        btrfs_block_digest(r->checksum_type,tx->chunk_leaf,r->node);
        rc=tx_write_logical(tx,tx->chunk_address,r->node,2,tx->chunk_leaf);
        if(rc!=IFS_FS_OK)return rc;
    }
    if(tx->data_bytes) {
        rc=tx_write_logical(tx,tx->data_fresh,tx->data_bytes,tx->data_kind,tx->data);
        if(rc!=IFS_FS_OK)return rc;
    }
    for(unsigned i=0;i<tx->trees;++i) {
        if(!tx->old[i].logical)continue;
        btrfs_block_digest(r->checksum_type,tx->leaf[i],r->node);
        rc=tx_write_logical(tx,le64(tx->leaf[i]+48),r->node,4,tx->leaf[i]);
        if(rc!=IFS_FS_OK)return rc;
    }
    for(size_t member=0;member<r->member_count;++member)
        if(r->members[member].host.flush(r->members[member].host.context))
            return IFS_FS_IO_ERROR;
    uint8_t *super=tx->super;
    infiltratr_store_le64(super+72,tx->generation);
    infiltratr_store_le64(super+80,tx->fresh);
    super[198]=tx->leaf[TX_ROOT][100];
    infiltratr_store_le64(super+120,tx->used);
    uint64_t volume_bytes=tx->resize_bytes?tx->resize_bytes:r->total;
    if(tx->resize_bytes) {
        infiltratr_store_le64(super+88,tx->chunk_address);
        infiltratr_store_le64(super+164,tx->generation);
        infiltratr_store_le64(super+112,volume_bytes);
        infiltratr_store_le64(super+209,volume_bytes);
    }
    if(le64(super+563)==r->generation)infiltratr_store_le64(super+563,tx->generation);
    /* Rotate past the previous backup set while retaining prior entries.
     * Read unchanged root identities from the original, verified roots. */
    unsigned next=0;
    for(unsigned i=0;i<4;++i)
        if(le64(super+2859+168*i+8)==r->generation)next=(i+1)%4;
    uint8_t *backup=super+2859+168*next;
    memset(backup,0,168);
    const uint64_t owners[]={1,3,2,5,4,7};
    for(unsigned i=0;i<6;++i) {
        uint64_t address,generation;
        unsigned level=0;
        if(i==0) {
            address=tx->fresh;generation=tx->generation;
            level=tx->leaf[TX_ROOT][100];
        }
        else if(i==1) { address=le64(super+88);generation=le64(super+164);level=super[199]; }
        else {
            uint32_t size;
            uint8_t *item=tx_find(tx->leaf[TX_ROOT],(Key){owners[i],ROOT_ITEM,0},&size);
            if(!item || size<239)return IFS_FS_CORRUPT;
            address=le64(item+176);generation=le64(item+160);level=item[238];
        }
        infiltratr_store_le64(backup+i*16,address);
        infiltratr_store_le64(backup+i*16+8,generation);
        backup[152+i]=(uint8_t)level;
    }
    infiltratr_store_le64(backup+96,volume_bytes);infiltratr_store_le64(backup+104,tx->used);
    infiltratr_store_le64(backup+112,1);
    const uint64_t mirrors[]={65536,UINT64_C(64)<<20,UINT64_C(256)<<30};
    /* Once publication starts an I/O error can leave the newer generation
     * on disk. Fence this mount until remount resolves which copy survived. */
    r->stale=true;
    uint8_t *member_block=allocate(r,4096);
    if(!member_block)return IFS_FS_NO_MEMORY;
    for(size_t reverse_member=r->member_count;reverse_member;--reverse_member) {
        Member *member=&r->members[reverse_member-1u];
        rc=read_member_super(r,member,member_block);
        if(rc!=IFS_FS_OK){release(r,member_block);return rc;}
        if(tx->resize_bytes)memcpy(member_block,super,4096);
        else {
            uint8_t device_item[98];memcpy(device_item,member_block+201,98);
            memcpy(member_block,super,4096);memcpy(member_block+201,device_item,98);
        }
        for(unsigned i=3;i>0;--i) {
            uint64_t at=mirrors[i-1];
            uint64_t member_bytes=tx->resize_bytes?volume_bytes:member->bytes;
            if(at>member_bytes || 4096>member_bytes-at)continue;
            infiltratr_store_le64(member_block+48,at);
            btrfs_seal_super(r->checksum_type,member_block);
            rc=ifs_fs_host_write_bytes_v2(&member->host,at,member_block,4096);
            if(rc!=IFS_FS_OK){release(r,member_block);return rc;}
            if(member->host.flush(member->host.context)) {
                release(r,member_block);return IFS_FS_IO_ERROR;
            }
        }
    }
    release(r,member_block);
    if(tx->resize_bytes && volume_bytes<r->device_bytes) {
        /* The new primary is durable. Retire old mirrors which would
         * otherwise identify the released tail as part of this member. */
        memset(super,0,4096);
        for(unsigned i=0;i<3;++i) {
            uint64_t at=mirrors[i];
            if(at+4096<=volume_bytes || at+4096>r->device_bytes)continue;
            rc=ifs_fs_host_write_bytes_v2(&r->host,at,super,4096);
            if(rc!=IFS_FS_OK)return rc;
            if(r->host.flush(r->host.context))return IFS_FS_IO_ERROR;
        }
    }
    if(tx->resize_bytes) {
        r->total=r->device_bytes=tx->resize_bytes;
        r->members[0].bytes=tx->resize_bytes;
    }
    r->used=tx->used;
    if(tx->trees>TX_CSUM)
        r->checksums=(Tree){tx->fresh+TX_CSUM*(uint64_t)r->node,tx->generation,7,
                            tx->leaf[TX_CSUM][100]};
    if(tx->old[TX_BLOCK].logical)
        r->block_groups=(Tree){tx->fresh+TX_BLOCK*(uint64_t)r->node,
                               tx->generation,11,0};
    r->generation=tx->generation;
    r->roots=(Tree){tx->fresh,tx->generation,1,tx->leaf[TX_ROOT][100]};
    r->files=(Tree){tx->fresh+TX_FILE*(uint64_t)r->node,tx->generation,
                    tx->old[TX_FILE].owner,tx->leaf[TX_FILE][100]};
    r->free_space=(Tree){tx->fresh+TX_FREE*(uint64_t)r->node,tx->generation,10,0};
    r->stale=false;
    return IFS_FS_OK;
}

static int tx_append_record(BtrfsTransaction *tx,Key key,uint32_t extra,uint8_t **out)
{
    uint8_t *leaf=tx->leaf[TX_FILE];
    uint32_t old;
    uint8_t *p=tx_find(leaf,key,&old);
    if(!p)return tx_insert(tx,TX_FILE,key,extra,out);
    if(extra>tx->r->node-old)return IFS_FS_NO_SPACE;
    uint8_t *saved=allocate(tx->r,old);
    if(!saved)return IFS_FS_NO_MEMORY;
    memcpy(saved,p,old);
    btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,key.id,key.type,key.offset));
    int rc=tx_insert(tx,TX_FILE,key,old+extra,&p);
    if(rc==IFS_FS_OK) { memcpy(p,saved,old);*out=p+old; }
    release(tx->r,saved);
    return rc;
}

/* Native compression property values are the same bytes used by Linux
 * btrfs property set. A requested codec is a policy, not a promise that
 * incompressible data will consume additional disk space. */
static const char compression_key[]="btrfs.compression";
static int tx_compression_value(const void *data,uint32_t bytes)
{
    if(!bytes)return 0;
    if(bytes==4 && !memcmp(data,"zlib",4))return 1;
    if(bytes==3 && !memcmp(data,"lzo",3))return 2;
    if(bytes==4 && !memcmp(data,"zstd",4))return 3;
    if((bytes==2 && !memcmp(data,"no",2)) ||
       (bytes==4 && !memcmp(data,"none",4)))return 0;
    return -1;
}
static int tx_file_compression(BtrfsReader *r,File file,unsigned *codec)
{
    *codec=0;
    if(!(file.inode.flags&BTRFS_COMPRESS))return IFS_FS_OK;
    if(file.inode.flags&BTRFS_NO_COMPRESS)return IFS_FS_CORRUPT;
    char value[4];
    XattrSearch search={.key=compression_key,.key_length=sizeof(compression_key)-1,
        .data=value,.capacity=sizeof(value)};
    Key item={file.id,XATTR_ITEM,
        btrfs_name_hash((const uint8_t*)compression_key,sizeof(compression_key)-1)};
    int rc=walk(r,file.tree,NULL,NULL,item,item,false,xattr_item,&search);
    if(rc!=IFS_FS_OK)return rc==IFS_FS_NO_SPACE?IFS_FS_CORRUPT:rc;
    if(!search.found){*codec=1;return IFS_FS_OK;}
    int policy=tx_compression_value(value,search.bytes);
    if(policy<=0)return IFS_FS_CORRUPT;
    *codec=(unsigned)policy;
    return IFS_FS_OK;
}

static int tx_acl_mode(const uint8_t *data,uint32_t bytes,uint32_t *mode);
static int tx_inherit_acl(uint8_t *data,uint32_t bytes,uint32_t *mode,bool *extended)
{
    uint32_t checked=*mode;
    int rc=tx_acl_mode(data,bytes,&checked);
    if(rc!=IFS_FS_OK)return rc;
    bool have_mask=false;
    *extended=false;
    for(uint32_t i=4;i<bytes;i+=8) {
        unsigned tag=le16(data+i);
        if(tag==16)have_mask=true;
        if(tag==2 || tag==8 || tag==16)*extended=true;
    }
    for(uint32_t i=4;i<bytes;i+=8) {
        unsigned tag=le16(data+i),permission=le16(data+i+2);
        if(tag==1)permission&=(*mode>>6)&7u;
        else if(tag==16 || (tag==4 && !have_mask))permission&=(*mode>>3)&7u;
        else if(tag==32)permission&=*mode&7u;
        infiltratr_store_le16(data+i+2,(uint16_t)permission);
    }
    return tx_acl_mode(data,bytes,mode);
}
static int tx_append_xattr(BtrfsTransaction *tx,uint64_t inode,const char *key,
                           const uint8_t *data,uint32_t bytes)
{
    uint32_t n=(uint32_t)strlen(key);uint8_t *p;
    int rc=tx_append_record(tx,(Key){inode,XATTR_ITEM,
        btrfs_name_hash((const uint8_t*)key,n)},30u+n+bytes,&p);
    if(rc!=IFS_FS_OK)return rc;
    infiltratr_store_le64(p+17,tx->generation);
    infiltratr_store_le16(p+25,(uint16_t)bytes);
    infiltratr_store_le16(p+27,(uint16_t)n);p[29]=8;
    memcpy(p+30,key,n);if(bytes)memcpy(p+30+n,data,bytes);
    return IFS_FS_OK;
}

static int tx_create_name(BtrfsReader *r,const char *path,uint32_t type,const char *target,
                          const File *linked)
{
    if(!r || !path || *path!='/')return IFS_FS_INVALID;
    size_t target_bytes=target?strlen(target):0;
    if(type==IFS_FS_ENTRY_LINK && !linked) {
        if(!target_bytes || target_bytes>=4096 || target_bytes>r->node-147u)
            return IFS_FS_INVALID;
    } else if(target || (!linked && type!=IFS_FS_ENTRY_FILE && type!=IFS_FS_ENTRY_DIRECTORY))
        return IFS_FS_UNSUPPORTED;
    const char *base=path;
    for(const char *c=path;*c;++c)if(*c=='/')base=c+1;
    size_t n=strlen(base),prefix=(size_t)(base-path);
    if(!n || n>255 || (n==1 && *base=='.') || (n==2 && !memcmp(base,"..",2)))
        return IFS_FS_INVALID;
    char *parent=allocate(r,prefix+1);
    if(!parent)return IFS_FS_NO_MEMORY;
    memcpy(parent,path,prefix);parent[prefix==1?1:prefix-1]=0;
    File dir;
    int rc=resolve_followed_directory(r,parent,&dir);
    release(r,parent);
    if(rc!=IFS_FS_OK)return rc;
    if((dir.inode.mode & 0170000u)!=0040000u)return IFS_FS_INVALID;
    if(dir.subvolume_stub || dir.tree.owner!=r->files.owner)return IFS_FS_UNSUPPORTED;
    /* Append-only directories may gain new names, but immutable/read-only
     * directories may not. Runtime flags do not change the tree layout. */
    if(dir.inode.flags&(BTRFS_INODE_READONLY|BTRFS_INODE_IMMUTABLE))return IFS_FS_ACCESS;
    if(dir.inode.flags&~(uint64_t)BTRFS_INODE_DIRECTORY_OPERATION_FLAGS)
        return IFS_FS_UNSUPPORTED;
    DirectorySearch existing={.match=base,.length=(uint32_t)n};
    rc=range(r,dir.tree,dir.id,DIR_INDEX,dir_item,&existing);
    if(rc!=IFS_FS_OK || existing.found)return rc!=IFS_FS_OK?rc:IFS_FS_EXISTS;
    uint8_t *default_acl=NULL,*access_acl=NULL;uint32_t acl_bytes=0;
    BtrfsTransaction tx={0};
    rc=tx_open(&tx,r,0,false);
    if(rc!=IFS_FS_OK)goto done;
    uint8_t *leaf=tx.leaf[TX_FILE], *v;
    uint64_t id=256,index=2;
    uint8_t inherited[4];uint32_t inherited_bytes=0;bool have_compression=false;
    uint32_t child_mode=type==IFS_FS_ENTRY_LINK?0120777u:type==IFS_FS_ENTRY_DIRECTORY?
        (0040755u|(dir.inode.mode&02000u)):0100644u;
    bool access_extended=false;
    for(unsigned i=0;i<le32(leaf+96);++i) {
        Key k=disk_key(leaf+101+25*i);
        if(k.id>=256 && k.id<=UINT64_MAX-255 && k.id>id)id=k.id;
        if(k.id==dir.id && k.type==DIR_INDEX && k.offset>=index) {
            if(k.offset==UINT64_MAX){rc=IFS_FS_NO_SPACE;goto done;}
            index=k.offset+1;
        }
        /* Ordinary user, trusted, security and access-ACL xattrs are not
         * inherited by Btrfs.  Inspect every packed record so hash collisions
         * cannot hide the two native policies which do inherit. */
        if(!linked && k.id==dir.id && k.type==XATTR_ITEM) {
            uint8_t *slot=leaf+101+25*i;
            uint32_t size=le32(slot+21);
            const uint8_t *prop=leaf+101+le32(slot+17),*end=prop+size;
            while(prop<end) {
                if((size_t)(end-prop)<30u){rc=IFS_FS_CORRUPT;goto done;}
                uint32_t value=le16(prop+25),key_bytes=le16(prop+27);
                if(!key_bytes || key_bytes>255u || prop[29]!=8 ||
                   key_bytes>(size_t)(end-prop)-30u ||
                   value>(size_t)(end-prop)-30u-key_bytes ||
                   btrfs_name_hash(prop+30,key_bytes)!=k.offset) {
                    rc=IFS_FS_CORRUPT;goto done;
                }
                const uint8_t *key=prop+30,*data=key+key_bytes;
                if(type!=IFS_FS_ENTRY_LINK &&
                   key_bytes==sizeof("system.posix_acl_default")-1 &&
                   !memcmp(key,"system.posix_acl_default",key_bytes)) {
                    if(default_acl || !value){rc=IFS_FS_CORRUPT;goto done;}
                    default_acl=allocate(r,value);
                    if(!default_acl){rc=IFS_FS_NO_MEMORY;goto done;}
                    memcpy(default_acl,data,value);acl_bytes=value;
                }
                if(type!=IFS_FS_ENTRY_LINK &&
                   key_bytes==sizeof(compression_key)-1 &&
                   !memcmp(key,compression_key,key_bytes)) {
                    if(have_compression || value>sizeof(inherited) ||
                       tx_compression_value(data,value)<0) {
                        rc=IFS_FS_CORRUPT;goto done;
                    }
                    have_compression=true;inherited_bytes=value;
                    memcpy(inherited,data,value);
                }
                prop=data+value;
            }
        }
    }
    if(default_acl) {
        access_acl=allocate(r,acl_bytes);
        if(!access_acl){rc=IFS_FS_NO_MEMORY;goto done;}
        memcpy(access_acl,default_acl,acl_bytes);
        rc=tx_inherit_acl(access_acl,acl_bytes,&child_mode,&access_extended);
        if(rc!=IFS_FS_OK)goto done;
    }
    Key dirkey={dir.id,DIR_ITEM,btrfs_name_hash((const uint8_t *)base,n)};
    uint32_t size;
    uint8_t *bucket=tx_find(leaf,dirkey,&size);
    if(bucket) {
        DirectorySearch search={.match=base,.length=(uint32_t)n};
        rc=dir_item(r,dirkey,bucket,size,&search);
        if(rc!=IFS_FS_OK || search.found){rc=IFS_FS_CORRUPT;goto done;}
    }
    if(linked) {
        id=linked->id;
        v=tx_find(leaf,(Key){id,INODE_ITEM,0},&size);
        if(!v || size!=160 || !le32(v+40) || le64(v+72)==UINT64_MAX) {
            rc=IFS_FS_CORRUPT;goto done;
        }
        if(le32(v+40)>=65535){rc=IFS_FS_NO_SPACE;goto done;}
        infiltratr_store_le32(v+40,le32(v+40)+1);
        infiltratr_store_le64(v+72,le64(v+72)+1);
        infiltratr_store_le64(v+8,tx.generation);
        infiltratr_store_le64(v+124,tx.now/1000000000);
        infiltratr_store_le32(v+132,(uint32_t)(tx.now%1000000000));
    } else {
        if(id>=UINT64_MAX-255){rc=IFS_FS_NO_SPACE;goto done;}
        ++id;
        rc=tx_insert(&tx,TX_FILE,(Key){id,INODE_ITEM,0},160,&v);
        if(rc!=IFS_FS_OK)goto done;
        infiltratr_store_le64(v,tx.generation);infiltratr_store_le64(v+8,tx.generation);
        infiltratr_store_le32(v+40,1);infiltratr_store_le32(v+44,dir.inode.uid);
        infiltratr_store_le32(v+48,dir.inode.gid);
        infiltratr_store_le64(v+16,target_bytes);infiltratr_store_le64(v+24,target_bytes);
        infiltratr_store_le32(v+52,child_mode);
        infiltratr_store_le64(v+72,1);
        /* Btrfs inherits compression and NOCOW policy from the parent.
         * Regular NOCOW files are also NODATASUM; directories and symlinks
         * carry only the inherited NODATACOW policy. */
        uint64_t child_flags=dir.inode.flags&BTRFS_COMPRESSION_FLAGS;
        if(dir.inode.flags&BTRFS_INODE_NODATACOW) {
            child_flags|=BTRFS_INODE_NODATACOW;
            if(type==IFS_FS_ENTRY_FILE)child_flags|=BTRFS_INODE_NODATASUM;
        }
        infiltratr_store_le64(v+64,child_flags);
        for(unsigned i=0;i<4;++i) {
            infiltratr_store_le64(v+112+12*i,tx.now/1000000000);
            infiltratr_store_le32(v+120+12*i,(uint32_t)(tx.now%1000000000));
        }
        if(inherited_bytes) {
            rc=tx_append_xattr(&tx,id,compression_key,inherited,inherited_bytes);
            if(rc!=IFS_FS_OK)goto done;
        }
        if(access_extended) {
            rc=tx_append_xattr(&tx,id,"system.posix_acl_access",access_acl,acl_bytes);
            if(rc!=IFS_FS_OK)goto done;
        }
        if(default_acl && type==IFS_FS_ENTRY_DIRECTORY) {
            rc=tx_append_xattr(&tx,id,"system.posix_acl_default",default_acl,acl_bytes);
            if(rc!=IFS_FS_OK)goto done;
        }
        if(target) {
            rc=tx_insert(&tx,TX_FILE,(Key){id,EXTENT_DATA,0},21+(uint32_t)target_bytes,&v);
            if(rc!=IFS_FS_OK)goto done;
            infiltratr_store_le64(v,tx.generation);infiltratr_store_le64(v+8,target_bytes);
            memcpy(v+21,target,target_bytes);
        }
    }
    rc=tx_append_record(&tx,(Key){id,12,dir.id},10+(uint32_t)n,&v);
    if(rc!=IFS_FS_OK)goto done;
    infiltratr_store_le64(v,index);infiltratr_store_le16(v+8,(uint16_t)n);
    memcpy(v+10,base,n);
    Key keys[]={dirkey,{dir.id,DIR_INDEX,index}};
    for(unsigned i=0;i<2;++i) {
        rc=i ? tx_insert(&tx,TX_FILE,keys[i],30+(uint32_t)n,&v) :
               tx_append_record(&tx,keys[i],30+(uint32_t)n,&v);
        if(rc!=IFS_FS_OK)goto done;
        infiltratr_store_le64(v,id);v[8]=INODE_ITEM;
        infiltratr_store_le64(v+17,tx.generation);infiltratr_store_le16(v+27,(uint16_t)n);
        v[29]=type==IFS_FS_ENTRY_LINK?7:type==IFS_FS_ENTRY_DIRECTORY?2:1;
        memcpy(v+30,base,n);
    }
    v=tx_find(leaf,(Key){dir.id,INODE_ITEM,0},&size);
    if(!v || size!=160 || le64(v+16)>UINT64_MAX-2*n || le64(v+72)==UINT64_MAX) {
        rc=IFS_FS_CORRUPT;goto done;
    }
    infiltratr_store_le64(v+16,le64(v+16)+2*n);infiltratr_store_le64(v+8,tx.generation);
    infiltratr_store_le64(v+72,le64(v+72)+1);
    for(unsigned i=1;i<=2;++i) {
        infiltratr_store_le64(v+112+12*i,tx.now/1000000000);
        infiltratr_store_le32(v+120+12*i,(uint32_t)(tx.now%1000000000));
    }
    rc=tx_publish(&tx);
done:
    release(r,access_acl);release(r,default_acl);
    tx_close(&tx);
    return rc;
}

int btrfs_reader_create(BtrfsReader *r,const char *path,uint32_t type,const char *target)
{
    return tx_create_name(r,path,type,target,NULL);
}
int btrfs_reader_hardlink(BtrfsReader *r,const char *existing,const char *path)
{
    if(!r)return IFS_FS_INVALID;
    File f;
    int rc=resolve_followed_entry(r,existing,&f);
    if(rc!=IFS_FS_OK)return rc;
    if(f.tree.owner!=r->files.owner || f.subvolume_stub ||
       f.inode.flags&((1u<<2)|(1u<<6)|(1u<<7)))
        return IFS_FS_ACCESS;
    uint32_t mode=f.inode.mode&0170000u;
    if(mode!=0100000u && mode!=0120000u)return IFS_FS_UNSUPPORTED;
    return tx_create_name(r,path,mode==0100000u?IFS_FS_ENTRY_FILE:IFS_FS_ENTRY_LINK,NULL,&f);
}

static int tx_add_file_allocation(BtrfsTransaction *tx,uint64_t inode,uint64_t offset,
                                  uint32_t logical,uint32_t disk_offset,uint32_t bytes,
                                  unsigned codec,const uint8_t *data,bool nodatasum)
{
    BtrfsReader *r=tx->r;
    uint64_t at=tx->data_fresh+disk_offset;
    uint8_t *p;
    int rc=tx_insert(tx,TX_EXTENT,(Key){at,168,bytes},53,&p);
    if(rc!=IFS_FS_OK)return rc;
    infiltratr_store_le64(p,1);infiltratr_store_le64(p+8,tx->generation);
    infiltratr_store_le64(p+16,1);p[24]=178;
    infiltratr_store_le64(p+25,r->files.owner);infiltratr_store_le64(p+33,inode);
    infiltratr_store_le64(p+41,offset);infiltratr_store_le32(p+49,1);
    if(!nodatasum) {
        unsigned width=btrfs_digest_size(r->checksum_type);
        uint32_t sectors=bytes/r->sector;
        rc=tx_insert(tx,TX_CSUM,(Key){UINT64_MAX-9,EXTENT_CSUM,at},sectors*width,&p);
        if(rc!=IFS_FS_OK)return rc;
        for(uint32_t i=0;i<sectors;++i)
            btrfs_digest(r->checksum_type,data+(size_t)i*r->sector,r->sector,p+i*width);
    }
    rc=tx_insert(tx,TX_FILE,(Key){inode,EXTENT_DATA,offset},53,&p);
    if(rc!=IFS_FS_OK)return rc;
    infiltratr_store_le64(p,tx->generation);infiltratr_store_le64(p+8,logical);
    p[16]=(uint8_t)codec;p[20]=1;infiltratr_store_le64(p+21,at);infiltratr_store_le64(p+29,bytes);
    infiltratr_store_le64(p+45,logical);
    if(codec==2 || codec==3)infiltratr_store_le64(tx->super+188,
        le64(tx->super+188)|(codec==2?UINT64_C(8):UINT64_C(16)));
    return tx_group_delta(tx,tx->data_chunk,bytes,true);
}

/* Pack each at-most-128KiB logical compression unit into the reserved
 * contiguous write buffer. Physical allocation records and checksums use
 * the sector-rounded encoded length, while file items retain logical size. */
static int tx_write_data_extents(BtrfsTransaction *tx,uint64_t inode,uint64_t offset,
                                 unsigned codec,bool nodatasum)
{
    BtrfsReader *r=tx->r;
    uint32_t logical=tx->data_bytes;
    if(!codec || logical<=r->sector)
        return tx_add_file_allocation(tx,inode,offset,logical,0,logical,0,tx->data,nodatasum);
    uint8_t *packed=allocate(r,logical);
    if(!packed)return IFS_FS_NO_MEMORY;
    uint32_t used=0;
    int rc=IFS_FS_OK;
    for(uint32_t pos=0;pos<logical;) {
        uint32_t amount=logical-pos;
        if(amount>128u*1024u)amount=128u*1024u;
        uint32_t stored=0;
        rc=btrfs_encode_extent(r,codec,tx->data+pos,amount,packed+used,&stored);
        if(rc!=IFS_FS_OK)break;
        unsigned actual=stored?codec:0;
        if(!stored){stored=amount;memcpy(packed+used,tx->data+pos,amount);}
        rc=tx_add_file_allocation(tx,inode,offset+pos,amount,used,stored,actual,
                                  packed+used,nodatasum);
        if(rc!=IFS_FS_OK)break;
        pos+=amount;used+=stored;
    }
    if(rc==IFS_FS_OK) {
        release(r,tx->data);tx->data=packed;tx->data_bytes=used;
    } else release(r,packed);
    return rc;
}

/* Checksum records can span adjacent allocations. Split boundary items
 * without losing digests belonging to either neighbour. Work backwards so
 * removing slots cannot invalidate the index of the next item to inspect. */
static int tx_drop_checksums(BtrfsTransaction *tx,uint64_t at,uint64_t bytes)
{
    BtrfsReader *r=tx->r;
    uint8_t *leaf=tx->leaf[TX_CSUM];
    unsigned width=btrfs_digest_size(r->checksum_type);
    uint64_t end=at+bytes;
    for(uint32_t i=le32(leaf+96);i>0;--i) {
        uint8_t *slot=leaf+101+25*(i-1);
        Key key=disk_key(slot);
        if(key.id!=UINT64_MAX-9 || key.type!=EXTENT_CSUM || key.offset>=end)continue;
        uint32_t size=le32(slot+21);
        if(!width || !size || size%width || key.offset%r->sector)return IFS_FS_CORRUPT;
        uint64_t span=(uint64_t)(size/width)*r->sector;
        if(span>UINT64_MAX-key.offset)return IFS_FS_CORRUPT;
        uint64_t stop=key.offset+span;
        if(stop<=at)continue;
        uint32_t left=key.offset<at?(uint32_t)((at-key.offset)/r->sector)*width:0;
        uint32_t right=stop>end?(uint32_t)((stop-end)/r->sector)*width:0;
        uint8_t *keep=left+right?allocate(r,left+right):NULL;
        if(left+right && !keep)return IFS_FS_NO_MEMORY;
        uint8_t *data=leaf+101+le32(slot+17);
        if(left)memcpy(keep,data,left);
        if(right)memcpy(keep+left,data+size-right,right);
        btrfs_leaf_remove(leaf,i-1);
        int rc=IFS_FS_OK;
        if(left) {
            rc=tx_insert(tx,TX_CSUM,key,left,&data);
            if(rc==IFS_FS_OK)memcpy(data,keep,left);
        }
        if(right && rc==IFS_FS_OK) {
            key.offset=end;
            rc=tx_insert(tx,TX_CSUM,key,right,&data);
            if(rc==IFS_FS_OK)memcpy(data,keep+left,right);
        }
        release(r,keep);
        if(rc!=IFS_FS_OK)return rc;
    }
    return IFS_FS_OK;
}
/* Release one ordinary data backreference. Native inline and external data
 * references share the extent item's total count; shared-parent references
 * are retained and counted even though this operation does not own them.
 * Free data and checksums only after the final reference disappears. */
static int tx_drop_file_allocation(BtrfsTransaction *tx,uint64_t owner,uint64_t inode,uint64_t file_offset,const uint8_t *extent)
{
    BtrfsReader *r=tx->r;
    uint64_t at=le64(extent+21),bytes=le64(extent+29);
    uint64_t delta=le64(extent+37),logical=le64(extent+45),ram=le64(extent+8);
    if(!at)return !bytes && !delta && extent[20]==1 ? IFS_FS_OK : IFS_FS_CORRUPT;
    if(!bytes || at%r->sector || bytes%r->sector || !logical || logical%r->sector ||
       delta%r->sector || delta>ram || delta>file_offset || logical>ram-delta ||
       (!extent[16] && ram!=bytes))
        return IFS_FS_CORRUPT;
    if(extent[16]>3 || extent[17] || le16(extent+18) ||
       (extent[20]!=1 && extent[20]!=2))return IFS_FS_UNSUPPORTED;
    const Mapping *data_group=tx_mapping(r,at,bytes,1u);
    if(!data_group)return IFS_FS_UNSUPPORTED;
    uint32_t size;
    Key key={at,168,bytes};
    uint8_t *allocs=tx->leaf[TX_EXTENT];
    uint8_t *ref=tx_find(allocs,key,&size);
    if(!ref)return IFS_FS_CORRUPT;
    if(size<24 || le64(ref+16)!=1 || !le64(ref))
        return IFS_FS_UNSUPPORTED;
    uint64_t references=0;
    uint32_t match=0,match_bytes=0;Key external={0};
    for(uint32_t pos=24;pos<size;) {
        uint32_t count,bytes;
        if(ref[pos]==178) {
            bytes=29;
            if(bytes>size-pos || !(count=le32(ref+pos+25)))return IFS_FS_UNSUPPORTED;
            if(le64(ref+pos+1)==owner && le64(ref+pos+9)==inode &&
               le64(ref+pos+17)==file_offset-delta) {
                if(match || external.type)return IFS_FS_CORRUPT;
                match=pos;match_bytes=bytes;
            }
        } else if(ref[pos]==184) {
            bytes=13;
            if(bytes>size-pos || !(count=le32(ref+pos+9)))return IFS_FS_UNSUPPORTED;
        } else return IFS_FS_UNSUPPORTED;
        if(references>UINT64_MAX-count)return IFS_FS_CORRUPT;
        references+=count;pos+=bytes;
    }
    for(uint32_t i=0;i<le32(allocs+96);++i) {
        uint8_t *slot=allocs+101+25*i;Key candidate=disk_key(slot);
        if(candidate.id!=at || (candidate.type!=178 && candidate.type!=184))continue;
        uint32_t bytes=le32(slot+21),count;
        uint8_t *item=allocs+101+le32(slot+17);
        if(candidate.type==178) {
            if(bytes!=28 || !(count=le32(item+24)))return IFS_FS_UNSUPPORTED;
            if(le64(item)==owner && le64(item+8)==inode &&
               le64(item+16)==file_offset-delta) {
                if(match || external.type)return IFS_FS_CORRUPT;
                external=candidate;
            }
        } else {
            if(bytes!=4 || !(count=le32(item)))return IFS_FS_UNSUPPORTED;
        }
        if(references>UINT64_MAX-count)return IFS_FS_CORRUPT;
        references+=count;
    }
    if((!match && !external.type) || references!=le64(ref))return IFS_FS_UNSUPPORTED;
    if(references>1) {
        if(match && le32(ref+match+match_bytes-4)>1) {
            infiltratr_store_le32(ref+match+match_bytes-4,
                                  le32(ref+match+match_bytes-4)-1);
            infiltratr_store_le64(ref,references-1);
            return IFS_FS_OK;
        }
        if(external.type) {
            uint8_t *item=tx_find(allocs,external,&size);
            if(!item || size!=28)return IFS_FS_CORRUPT;
            uint32_t count=le32(item+24);
            if(count>1) {
                infiltratr_store_le32(item+24,count-1);
                ref=tx_find(allocs,key,&size);
                if(!ref)return IFS_FS_CORRUPT;
                infiltratr_store_le64(ref,references-1);
                return IFS_FS_OK;
            }
            btrfs_leaf_remove(allocs,btrfs_slot_index(allocs,
                external.id,external.type,external.offset));
            ref=tx_find(allocs,key,&size);
            if(!ref)return IFS_FS_CORRUPT;
            infiltratr_store_le64(ref,references-1);
            return IFS_FS_OK;
        }
        uint8_t *remaining=allocate(r,size-match_bytes);
        if(!remaining)return IFS_FS_NO_MEMORY;
        memcpy(remaining,ref,match);
        memcpy(remaining+match,ref+match+match_bytes,size-match-match_bytes);
        infiltratr_store_le64(remaining,references-1);
        btrfs_leaf_remove(allocs,btrfs_slot_index(allocs,key.id,key.type,key.offset));
        int rc=tx_insert(tx,TX_EXTENT,key,size-match_bytes,&ref);
        if(rc==IFS_FS_OK)memcpy(ref,remaining,size-match_bytes);
        release(r,remaining);
        return rc;
    }
    if(external.type)
        btrfs_leaf_remove(allocs,btrfs_slot_index(allocs,
            external.id,external.type,external.offset));
    int rc=tx_drop_checksums(tx,at,bytes);
    if(rc!=IFS_FS_OK)return rc;
    btrfs_leaf_remove(allocs,btrfs_slot_index(allocs,key.id,key.type,key.offset));
    return tx_group_delta(tx,data_group,bytes,false);
}

/* The ordinary data backreference identifies the original file offset
 * (item key minus allocation offset). Slicing preserves that identity.
 * Two retained items referencing one allocation require one extra ref. */
static int tx_share_extent(BtrfsTransaction *,Key,const uint8_t *,uint32_t,uint64_t,uint64_t);

static int tx_insert_slice(BtrfsTransaction *tx,Key key,const uint8_t old[53],
                           uint64_t skip,uint64_t length)
{
    uint8_t *p;
    key.offset+=skip;
    int rc=tx_insert(tx,TX_FILE,key,53,&p);
    if(rc!=IFS_FS_OK)return rc;
    memcpy(p,old,53);
    infiltratr_store_le64(p+37,le64(old+21)?le64(old+37)+skip:0);
    infiltratr_store_le64(p+45,length);
    if(!le64(old+21))infiltratr_store_le64(p+8,length);
    return IFS_FS_OK;
}

/* Replace only the sector-aligned window touched by a write. Unaffected
 * file extents, their checksums, and shared allocation references remain
 * intact. All reference changes are staged in the same CoW transaction.
 * Inline files use the existing conversion path; unsupported allocation
 * layouts are rejected before the publication routine can write anything. */
static int tx_change_window(BtrfsReader *r,File file,uint64_t offset,
                            const void *source,uint32_t bytes,bool truncate,unsigned codec)
{
    bool nodatasum=(file.inode.flags&BTRFS_INODE_NODATASUM)!=0;
    uint64_t end=offset+bytes, start=offset-offset%r->sector;
    if(end>UINT64_MAX-(r->sector-1u))return IFS_FS_UNSUPPORTED;
    uint64_t rounded=(end+r->sector-1u)&~((uint64_t)r->sector-1u);
    uint64_t stop=rounded,span=stop-start;
    bool shrinking=truncate && end<file.inode.size;
    uint64_t size=truncate?end:(end>file.inode.size?end:file.inode.size);
    if(truncate) {
        /* At most one partial boundary sector needs CoW. Shrinking
         * drops every extent beyond that boundary; growing preserves
         * the old prefix and describes the new space with holes. */
        uint64_t boundary=shrinking?end:file.inode.size;
        start=boundary-boundary%r->sector;
        span=boundary%r->sector?r->sector:0;
        stop=shrinking?UINT64_MAX:start+span;
    }
    unsigned width=btrfs_digest_size(r->checksum_type);
    if((!nodatasum && !width) || span>UINT32_MAX ||
       (!nodatasum && span/r->sector>(r->node-126u)/width))
        return IFS_FS_UNSUPPORTED;
    BtrfsTransaction tx={0};
    int rc=tx_open(&tx,r,(uint32_t)span,true);
    if(rc!=IFS_FS_OK)goto done;
    uint8_t *leaf=tx.leaf[TX_FILE];
    uint32_t first=btrfs_slot_index(leaf,file.id,EXTENT_DATA,0);
    uint32_t last=first,count=le32(leaf+96);
    uint64_t previous=0,removed=0;
    /* Validate extent ordering and geometry before changing any records.
     * Inline data needs conversion rather than splitting a disk extent. */
    for(;last<count;++last) {
        uint8_t *slot=leaf+101+25*last;Key k=disk_key(slot);
        if(k.id!=file.id || k.type!=EXTENT_DATA)break;
        uint32_t n=le32(slot+21);
        uint8_t *p=leaf+101+le32(slot+17);
        if(n<21){rc=IFS_FS_CORRUPT;goto done;}
        if(!p[20]){rc=IFS_FS_UNSUPPORTED;goto done;}
        if(n!=53 || p[20]>2){rc=IFS_FS_CORRUPT;goto done;}
        if(p[16]>3 || p[17] || le16(p+18)){rc=IFS_FS_UNSUPPORTED;goto done;}
        uint64_t len=le64(p+45),delta=le64(p+37),disk=le64(p+21),
                 allocated=le64(p+29),ram=le64(p+8);
        if(!len || len%r->sector || k.offset%r->sector ||
           k.offset<previous || (!r->implicit_holes && k.offset!=previous) ||
           len>UINT64_MAX-k.offset) {rc=IFS_FS_CORRUPT;goto done;}
        if(disk) {
            /* Compressed allocations describe logical slices of their
             * decoded RAM extent, not slices of the encoded disk bytes.
             * Keep the encoded allocation and its checksums referenced
             * by retained bookends; the replacement window is independent. */
            if(disk%r->sector || allocated%r->sector || delta%r->sector ||
               !allocated || !ram || delta>ram || len>ram-delta ||
               allocated>UINT64_MAX-disk ||
               (!p[16] && ram!=allocated) ||
               (p[16] && (p[20]!=1 || ram>128u*1024u || allocated>128u*1024u))) {
                rc=IFS_FS_CORRUPT;goto done;
            }
        } else if(allocated || delta || p[16] || p[20]!=1) {
            rc=IFS_FS_CORRUPT;goto done;
        }
        previous=k.offset+len;
    }
    if(!r->implicit_holes && previous<file.inode.size) {
        rc=IFS_FS_CORRUPT;goto done;
    }
    if(span) {
        tx.data=allocate(r,(size_t)span);
        if(!tx.data){rc=IFS_FS_NO_MEMORY;goto done;}
        memset(tx.data,0,(size_t)span);
        uint64_t keep_end=shrinking?end:file.inode.size;
        if(start<keep_end) {
            uint64_t available=keep_end-start;
            uint32_t keep=(uint32_t)(available<span?available:span);
            rc=read_contents(r,&file,start,tx.data,keep);
            if(rc!=IFS_FS_OK)goto done;
        }
        if(!truncate)memcpy(tx.data+(size_t)(offset-start),source,bytes);
    }
    for(uint32_t i=last;i>first;) {
        uint8_t *slot=leaf+101+25*(--i);Key key=disk_key(slot);
        uint8_t old[53];memcpy(old,leaf+101+le32(slot+17),53);
        uint64_t extent_end=key.offset+le64(old+45);
        if(start==stop || extent_end<=start || key.offset>=stop)continue;
        uint64_t lo=key.offset>start?key.offset:start;
        uint64_t hi=extent_end<stop?extent_end:stop;
        uint64_t left=lo-key.offset,right=extent_end-hi;
        if(le64(old+21)) {
            if(hi-lo>UINT64_MAX-removed){rc=IFS_FS_CORRUPT;goto done;}
            removed+=hi-lo;
            if(left && right)rc=tx_share_extent(&tx,key,old,53,r->files.owner,r->files.owner);
            else if(!left && !right)
                rc=tx_drop_file_allocation(&tx,r->files.owner,file.id,key.offset,old);
            if(rc!=IFS_FS_OK)goto done;
        }
        btrfs_leaf_remove(leaf,i);
        if(left)rc=tx_insert_slice(&tx,key,old,0,left);
        if(rc==IFS_FS_OK && right)rc=tx_insert_slice(&tx,key,old,hi-key.offset,right);
        if(rc!=IFS_FS_OK)goto done;
    }
    /* Old-format volumes describe gaps explicitly. The new allocation
     * starts at start, not zero, so a sparse extension consumes no data
     * blocks for the gap. */
    if(!r->implicit_holes && !truncate && start>previous) {
        uint8_t *hole;
        rc=tx_insert(&tx,TX_FILE,(Key){file.id,EXTENT_DATA,previous},53,&hole);
        if(rc!=IFS_FS_OK)goto done;
        infiltratr_store_le64(hole,tx.generation);
        infiltratr_store_le64(hole+8,start-previous);
        hole[20]=1;infiltratr_store_le64(hole+45,start-previous);
    }
    if(span) {
        rc=tx_write_data_extents(&tx,file.id,start,codec,nodatasum);
        if(rc!=IFS_FS_OK)goto done;
    }
    if(truncate && !shrinking && !r->implicit_holes) {
        uint64_t hole_start=previous>start+span?previous:start+span;
        if(rounded>hole_start) {
            uint8_t *hole;
            rc=tx_insert(&tx,TX_FILE,(Key){file.id,EXTENT_DATA,hole_start},53,&hole);
            if(rc!=IFS_FS_OK)goto done;
            infiltratr_store_le64(hole,tx.generation);
            infiltratr_store_le64(hole+8,rounded-hole_start);
            hole[20]=1;infiltratr_store_le64(hole+45,rounded-hole_start);
        }
    }
    uint32_t inode_bytes;
    uint8_t *item=tx_find(leaf,(Key){file.id,INODE_ITEM,0},&inode_bytes);
    if(!item || inode_bytes!=160 || le64(item+72)==UINT64_MAX ||
       le64(item+24)<removed || span>UINT64_MAX-(le64(item+24)-removed)) {
        rc=IFS_FS_CORRUPT;goto done;
    }
    infiltratr_store_le64(item+8,tx.generation);
    infiltratr_store_le64(item+16,size);
    infiltratr_store_le64(item+24,le64(item+24)-removed+span);
    infiltratr_store_le64(item+72,le64(item+72)+1);
    for(unsigned i=1;i<=2;++i) {
        infiltratr_store_le64(item+112+12*i,tx.now/1000000000);
        infiltratr_store_le32(item+120+12*i,(uint32_t)(tx.now%1000000000));
    }
    rc=tx_publish(&tx);
done:
    tx_close(&tx);
    return rc;
}

typedef struct {
    uint64_t id,size,destination,reserve;
    uint8_t digest[32];
} Relocation;

/* Growth uses a dedicated single-device data group. Recheck both the
 * extent records and the physical allocation page before publication.
 * A planned gap stays free, it is never a fake allocation or file. */
static int tx_growth_free(BtrfsReader *r,const Mapping *m,uint64_t at,uint64_t bytes)
{
    if(!m || m->flags!=1u || m->stripes!=1u || m->stripe[0].device!=r->device ||
       at<m->logical || at-m->logical>=m->length || bytes>m->length-(at-m->logical))
        return IFS_FS_UNSUPPORTED;
    const uint64_t physical=m->stripe[0].physical+(at-m->logical);
    IfsFsAllocationRangeV2 span;uint32_t n=0;
    int rc=btrfs_reader_allocation(r,physical,&span,1u,&n);
    if(rc!=IFS_FS_OK)return rc;
    if(n!=1 || span.physical_offset!=physical || span.state!=IFS_FS_SPACE_FREE ||
       span.length<bytes)return IFS_FS_NO_SPACE;
    return IFS_FS_OK;
}

static int tx_change_data(BtrfsReader *r,File file,uint64_t offset,const void *source,
                          uint32_t bytes,bool truncate,bool relocate,bool planning,
                          const Relocation *move)
{
    int rc;
    if((file.inode.mode&0170000u)!=0100000u || file.tree.owner!=r->files.owner)
        return IFS_FS_UNSUPPORTED;
    if(file.inode.flags & ((1u<<2)|(1u<<6)))return IFS_FS_ACCESS;
    if((file.inode.flags & (1u<<7)) && (truncate || offset!=file.inode.size))
        return IFS_FS_ACCESS;
    if((file.inode.flags&BTRFS_INODE_NODATACOW) &&
       !(file.inode.flags&BTRFS_INODE_NODATASUM))return IFS_FS_CORRUPT;
    /* SYNC is already satisfied by the durable Common transaction. NODUMP
     * and NOATIME do not alter file-data layout. PREALLOC extents are split
     * by the window writer so only the written range becomes regular data.
     * NODATACOW data may still
     * acquire a private CoW extent when its allocation cannot be overwritten
     * safely (the same rule used after snapshots); the inode retains its
     * native NODATACOW policy and the replacement extent remains NODATASUM. */
    if(file.inode.flags&~(uint64_t)BTRFS_INODE_FILE_OPERATION_FLAGS)
        return IFS_FS_UNSUPPORTED;
    unsigned codec=0;
    if(!relocate) {
        rc=tx_file_compression(r,file,&codec);
        if(rc!=IFS_FS_OK)return rc;
    }
    if((file.inode.flags&BTRFS_INODE_NODATASUM) && codec)
        return IFS_FS_UNSUPPORTED;
    if(!planning && ((r->host.capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(r->host.capabilities&IFS_FS_HOST_EXCLUSIVE)))return IFS_FS_ACCESS;
    if(!relocate && ((!truncate && !bytes) || (truncate && offset==file.inode.size)))return IFS_FS_OK;
    uint64_t end=offset+bytes;
    if(!relocate && !planning && (truncate || bytes) &&
       (file.inode.size>=r->sector || end>=r->sector)) {
        rc=tx_change_window(r,file,offset,source,bytes,truncate,codec);
        /* The legacy whole-file path remains necessary for inline extents.
         * Only an explicit unsupported result can select it: I/O failures
         * must never trigger a second publication attempt. */
        if(rc!=IFS_FS_UNSUPPORTED)return rc;
    }
    uint64_t size=truncate?offset:(end>file.inode.size?end:file.inode.size);
    uint64_t allocated=0;
    if(relocate || size>=r->sector || size+21u>r->node/2) {
        if(size>UINT64_MAX-(r->sector-1u))return IFS_FS_UNSUPPORTED;
        bool nodatasum=(file.inode.flags&BTRFS_INODE_NODATASUM)!=0;
        unsigned width=btrfs_digest_size(r->checksum_type);
        if((!nodatasum && !width) ||
           (!nodatasum && size>(uint64_t)((r->node-126)/width)*r->sector))
            return IFS_FS_UNSUPPORTED;
        allocated=((size+r->sector-1)/r->sector)*r->sector;
        if(allocated>UINT32_MAX)return IFS_FS_UNSUPPORTED;
    }
    BtrfsTransaction tx={.planning=planning};
    rc=tx_open(&tx,r,(uint32_t)allocated,true);
    if(rc!=IFS_FS_OK)goto done;
    if(move && move->reserve) {
        if(!relocate || !allocated || move->size!=size || move->id!=file.id ||
           tx.chunk->flags!=4u || move->reserve>UINT64_MAX-allocated) {
            rc=IFS_FS_UNSUPPORTED;goto done;
        }
        uint64_t span=allocated+move->reserve;
        const Mapping *m=tx_mapping(r,move->destination,span,1u);
        rc=tx_growth_free(r,m,move->destination,span);
        if(rc==IFS_FS_OK)rc=tx_confirm_free(&tx,m,move->destination,span);
        if(rc!=IFS_FS_OK)goto done;
        tx.data_chunk=m;tx.data_fresh=move->destination;
    }
    uint8_t *leaf=tx.leaf[TX_FILE];
    Key key={file.id,EXTENT_DATA,0};
    uint32_t index=btrfs_slot_index(leaf,key.id,key.type,key.offset), count=le32(leaf+96);
    uint32_t stop=index;
    while(stop<count) {
        Key actual=disk_key(leaf+101+25*stop);
        if(actual.id!=file.id || actual.type!=EXTENT_DATA)break;
        ++stop;
    }
    size_t buffer_bytes=allocated?(size_t)allocated:(size_t)size;
    uint8_t *plain=buffer_bytes?allocate(r,buffer_bytes):NULL;
    if(size && !plain) {rc=IFS_FS_NO_MEMORY;goto done;}
    if(size) {
        memset(plain,0,buffer_bytes);
        uint32_t keep=(uint32_t)(size<file.inode.size?size:file.inode.size);
        if(keep)rc=read_contents(r,&file,0,plain,keep);
        if(rc==IFS_FS_OK && !truncate && bytes)memcpy(plain+offset,source,bytes);
    }
    while(rc==IFS_FS_OK && stop>index) {
        uint8_t *slot=leaf+101+25*(--stop);
        Key old=disk_key(slot);
        uint32_t extent_bytes=le32(slot+21);
        uint8_t *extent=leaf+101+le32(slot+17);
        if(extent_bytes<21)rc=IFS_FS_CORRUPT;
        else if(!extent[20]) {
            if(old.offset || le64(extent+8)!=file.inode.size)rc=IFS_FS_CORRUPT;
        } else if(extent_bytes!=53)rc=IFS_FS_CORRUPT;
        else rc=tx_drop_file_allocation(&tx,r->files.owner,file.id,old.offset,extent);
        if(rc==IFS_FS_OK)btrfs_leaf_remove(leaf,stop);
    }
    if(rc==IFS_FS_OK && allocated) {
        tx.data=plain;plain=NULL;
        rc=tx_write_data_extents(&tx,file.id,0,codec,
            (file.inode.flags&BTRFS_INODE_NODATASUM)!=0);
    } else if(rc==IFS_FS_OK && size) {
        uint8_t *extent;
        rc=tx_insert(&tx,TX_FILE,key,21+(uint32_t)size,&extent);
        if(rc==IFS_FS_OK) {
            infiltratr_store_le64(extent,tx.generation);
            infiltratr_store_le64(extent+8,size);
            memcpy(extent+21,plain,(size_t)size);
        }
    }
    release(r,plain);
    if(rc!=IFS_FS_OK)goto done;
    uint32_t inode_bytes;
    uint8_t *inode_item=tx_find(leaf,(Key){file.id,INODE_ITEM,0},&inode_bytes);
    if(!inode_item || inode_bytes!=160 || le64(inode_item+72)==UINT64_MAX) {
        rc=IFS_FS_CORRUPT;goto done;
    }
    infiltratr_store_le64(inode_item+8,tx.generation);
    infiltratr_store_le64(inode_item+16,size);infiltratr_store_le64(inode_item+24,allocated?allocated:size);
    if(!relocate)infiltratr_store_le64(inode_item+72,le64(inode_item+72)+1);
    for(unsigned i=1;!relocate && i<=2;++i) {
        infiltratr_store_le64(inode_item+112+12*i,tx.now/1000000000);
        infiltratr_store_le32(inode_item+120+12*i,(uint32_t)(tx.now%1000000000));
    }
    rc=tx_publish(&tx);
done:
    tx_close(&tx);
    return rc;
}

int btrfs_reader_change_data(BtrfsReader *r,const char *path,uint64_t offset,
                             const void *source,uint32_t bytes,bool truncate)
{
    if(!r || (!truncate && bytes && !source) || bytes>UINT64_MAX-offset)
        return IFS_FS_INVALID;
    File f;
    int rc=resolve_open_target(r,path,false,&f);
    return rc==IFS_FS_OK ? tx_change_data(r,f,offset,source,bytes,truncate,false,false,NULL) : rc;
}

static void tx_store_time(uint8_t *field,int64_t ns)
{
    const int64_t scale=INT64_C(1000000000);
    int64_t seconds=ns/scale, remainder=ns%scale;
    if(remainder<0) { --seconds;remainder+=scale; }
    infiltratr_store_le64(field,(uint64_t)seconds);
    infiltratr_store_le32(field+8,(uint32_t)remainder);
}
static int tx_chmod_acl(BtrfsTransaction *tx,uint64_t inode,uint32_t mode)
{
    static const char key[]="system.posix_acl_access";
    uint32_t size;
    uint8_t *item=tx_find(tx->leaf[TX_FILE],(Key){inode,XATTR_ITEM,
        btrfs_name_hash((const uint8_t*)key,sizeof(key)-1)},&size);
    if(!item)return IFS_FS_CORRUPT;
    unsigned found=0;
    for(uint32_t pos=0;pos<size;) {
        uint8_t *record=item+pos;
        if(size-pos<30u)return IFS_FS_CORRUPT;
        uint32_t value=le16(record+25),name=le16(record+27);
        if(!name || name>255u || name>size-pos-30u ||
           value>size-pos-30u-name || record[29]!=8 ||
           btrfs_name_hash(record+30,name)!=
               btrfs_name_hash((const uint8_t*)key,sizeof(key)-1))
            return IFS_FS_CORRUPT;
        if(name==sizeof(key)-1 && !memcmp(record+30,key,name)) {
            if(++found!=1)return IFS_FS_CORRUPT;
            uint8_t *acl=record+30+name;uint32_t checked=mode;
            int rc=tx_acl_mode(acl,value,&checked);
            if(rc!=IFS_FS_OK)return IFS_FS_CORRUPT;
            bool mask=false;
            for(uint32_t i=4;i<value;i+=8)if(le16(acl+i)==16)mask=true;
            for(uint32_t i=4;i<value;i+=8) {
                unsigned tag=le16(acl+i),permission=le16(acl+i+2);
                if(tag==1)permission=(mode>>6)&7u;
                else if(tag==16 || (tag==4 && !mask))permission=(mode>>3)&7u;
                else if(tag==32)permission=mode&7u;
                infiltratr_store_le16(acl+i+2,(uint16_t)permission);
            }
            infiltratr_store_le64(record+17,tx->generation);
        }
        pos+=30u+name+value;
    }
    return found?IFS_FS_OK:IFS_FS_CORRUPT;
}
int btrfs_reader_set_metadata(BtrfsReader *r,const char *path,const IfsFsMetadataV2 *update)
{
    if(!r || !update || update->structure_bytes<sizeof(*update) ||
       !update->mask || (update->mask&~IFS_FS_METADATA_ALL))return IFS_FS_INVALID;
    File f;
    int rc=resolve_followed_target(r,path,&f);
    if(rc!=IFS_FS_OK)return rc;
    if(f.subvolume_stub || f.tree.owner!=r->files.owner)return IFS_FS_UNSUPPORTED;
    uint64_t mutable_attributes=BTRFS_INODE_MUTABLE_ATTRIBUTES;
    if((f.inode.mode&0170000u)==0040000u)
        mutable_attributes|=BTRFS_INODE_NODATACOW;
    if(update->mask&IFS_FS_METADATA_ATTRIBUTES) {
        uint32_t current=(uint32_t)f.inode.flags;
        if(update->attributes&~BTRFS_INODE_FLAG_MASK)return IFS_FS_INVALID;
        if((update->attributes&BTRFS_INODE_DIRSYNC) &&
           (f.inode.mode&0170000u)!=0040000u)return IFS_FS_INVALID;
        uint32_t cow_change=(update->attributes^current)&
            (BTRFS_INODE_NODATACOW|BTRFS_INODE_NODATASUM);
        if(cow_change && (update->attributes&BTRFS_INODE_NODATACOW) &&
           (current&BTRFS_COMPRESSION_FLAGS))return IFS_FS_INVALID;
        if(cow_change && (f.inode.mode&0170000u)==0100000u) {
            /* Linux exposes NOCOW as one file attribute. On an empty regular
             * file it sets or clears both native bits because checksummed
             * NOCOW data is not a valid Btrfs layout. */
            if(f.inode.size)return IFS_FS_UNSUPPORTED;
            bool nocow=(update->attributes&BTRFS_INODE_NODATACOW)!=0;
            bool nodatasum=(update->attributes&BTRFS_INODE_NODATASUM)!=0;
            if(nocow!=nodatasum)return IFS_FS_INVALID;
            mutable_attributes|=BTRFS_INODE_NODATACOW|BTRFS_INODE_NODATASUM;
        } else if(cow_change && (f.inode.mode&0170000u)!=0040000u) {
            return IFS_FS_UNSUPPORTED;
        }
        /* Data COW, checksum, compression, preallocation and internal root
         * flags describe an existing file layout and require dedicated
         * operations. A directory has no data extents, so its NODATACOW bit
         * is a mutable inheritance policy for newly created children. */
        if((update->attributes^current)&~mutable_attributes)
            return IFS_FS_UNSUPPORTED;
    }
    if((update->mask&~IFS_FS_METADATA_ATTRIBUTES) &&
       (f.inode.flags&(BTRFS_INODE_READONLY|BTRFS_INODE_IMMUTABLE|BTRFS_INODE_APPEND)))
        return IFS_FS_ACCESS;
    bool chmod_acl=false;
    if(update->mask&IFS_FS_METADATA_MODE) {
        uint32_t type=update->mode&0170000u;
        if((update->mode&~0177777u) || (type && type!=(f.inode.mode&0170000u)))
            return IFS_FS_INVALID;
        /* An extended ACL needs its group mask updated with chmod. */
        uint32_t bytes;
        rc=btrfs_reader_get_acl(r,path,NULL,0,&bytes);
        if(rc==IFS_FS_OK || rc==IFS_FS_NO_SPACE)chmod_acl=true;
        else if(rc!=IFS_FS_NOT_FOUND)return rc;
    }
    BtrfsTransaction tx={0};
    rc=tx_open(&tx,r,0,false);
    if(rc!=IFS_FS_OK)goto done;
    uint32_t size;
    uint8_t *item=tx_find(tx.leaf[TX_FILE],(Key){f.id,INODE_ITEM,0},&size);
    if(!item || size!=160 || le64(item+72)==UINT64_MAX) {rc=IFS_FS_CORRUPT;goto done;}
    if(update->mask&IFS_FS_METADATA_CREATED)tx_store_time(item+148,update->created_ns);
    if(update->mask&IFS_FS_METADATA_MODIFIED)tx_store_time(item+136,update->modified_ns);
    if(update->mask&IFS_FS_METADATA_ACCESSED)tx_store_time(item+112,update->accessed_ns);
    if(update->mask&IFS_FS_METADATA_CHANGED)tx_store_time(item+124,update->changed_ns);
    if(chmod_acl) {
        rc=tx_chmod_acl(&tx,f.id,update->mode);
        if(rc!=IFS_FS_OK)goto done;
    }
    if(update->mask&IFS_FS_METADATA_MODE)
        infiltratr_store_le32(item+52,(f.inode.mode&0170000u)|(update->mode&07777u));
    if(update->mask&IFS_FS_METADATA_OWNER)infiltratr_store_le32(item+44,update->owner);
    if(update->mask&IFS_FS_METADATA_GROUP)infiltratr_store_le32(item+48,update->group);
    if(update->mask&IFS_FS_METADATA_ATTRIBUTES) {
        uint64_t flags=le64(item+64)&~mutable_attributes;
        flags|=update->attributes&mutable_attributes;
        infiltratr_store_le64(item+64,flags);
    }
    infiltratr_store_le64(item+8,tx.generation);infiltratr_store_le64(item+72,le64(item+72)+1);
    rc=tx_publish(&tx);
done:
    tx_close(&tx);
    return rc;
}

/* Delete a single packed directory or inode-reference record. Hash
 * collisions and multiple links in one directory share a single leaf item. */
static int tx_unlink_record(BtrfsTransaction *tx,Key key,const char *name,size_t n,
                            uint64_t inode,uint64_t sequence,bool root_link)
{
    uint8_t *leaf=tx->leaf[TX_FILE];uint32_t size;
    uint8_t *p=tx_find(leaf,key,&size);
    if(!p)return IFS_FS_CORRUPT;
    unsigned header=key.type==12?10:30, match=0, at=0, length=0;
    for(unsigned pos=0;pos<size;) {
        if(size-pos<header)return IFS_FS_CORRUPT;
        uint8_t *entry=p+pos;
        unsigned namesize=le16(entry+(header==10?8:27));
        if(!namesize || namesize>255 || namesize>size-pos-header ||
           (header==30 && le16(entry+25)))return IFS_FS_CORRUPT;
        if(namesize==n && !memcmp(entry+header,name,n)) {
            if(++match!=1 || (header==10 ? le64(entry)!=sequence :
                le64(entry)!=inode || entry[8]!=(root_link?ROOT_ITEM:INODE_ITEM) ||
                le64(entry+9)!=(root_link?UINT64_MAX:0)))
                return IFS_FS_CORRUPT;
            at=pos;length=header+namesize;
        }
        pos+=header+namesize;
    }
    if(!match || (key.type==DIR_INDEX && length!=size))return IFS_FS_CORRUPT;
    uint8_t *retained=NULL;
    if(size!=length) {
        retained=allocate(tx->r,size-length);
        if(!retained)return IFS_FS_NO_MEMORY;
        memcpy(retained,p,at);memcpy(retained+at,p+at+length,size-at-length);
    }
    btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,key.id,key.type,key.offset));
    if(!retained)return IFS_FS_OK;
    int rc=tx_insert(tx,TX_FILE,key,size-length,&p);
    if(rc==IFS_FS_OK)memcpy(p,retained,size-length);
    release(tx->r,retained);
    return rc;
}

/* Remove one namespace link and retire the inode only when it was the last
 * link. Directory callers must already have removed the name records. */
static int tx_drop_link_target(BtrfsTransaction *tx,File file)
{
    uint8_t *leaf=tx->leaf[TX_FILE];uint32_t size;
    uint8_t *item=tx_find(leaf,(Key){file.id,INODE_ITEM,0},&size);
    if(!item || size!=160 || !le32(item+40))return IFS_FS_CORRUPT;
    uint32_t links=le32(item+40);
    if((file.inode.mode&0170000u)==0040000u && (links!=1 || file.inode.size))
        return IFS_FS_ACCESS;
    if(links==1) {
        for(uint32_t i=le32(leaf+96);i;--i) {
            uint8_t *slot=leaf+101+25*(i-1);Key k=disk_key(slot);
            if(k.id!=file.id)continue;
            if(k.type==EXTENT_DATA) {
                uint8_t *extent=leaf+101+le32(slot+17);
                if(le32(slot+21)<21)return IFS_FS_CORRUPT;
                if(extent[20]) {
                    if(le32(slot+21)!=53)return IFS_FS_UNSUPPORTED;
                    int rc=tx_drop_file_allocation(tx,tx->r->files.owner,file.id,k.offset,extent);
                    if(rc!=IFS_FS_OK)return rc;
                }
            } else if(k.type!=INODE_ITEM && k.type!=XATTR_ITEM) {
                return IFS_FS_UNSUPPORTED;
            }
            btrfs_leaf_remove(leaf,i-1);
        }
    } else {
        item=tx_find(leaf,(Key){file.id,INODE_ITEM,0},&size);
        if(!item || size!=160 || le64(item+72)==UINT64_MAX)return IFS_FS_CORRUPT;
        infiltratr_store_le32(item+40,links-1);
        infiltratr_store_le64(item+8,tx->generation);
        infiltratr_store_le64(item+72,le64(item+72)+1);
        tx_store_time(item+124,(int64_t)tx->now);
    }
    return IFS_FS_OK;
}

int btrfs_reader_remove(BtrfsReader *r,const char *path)
{
    if(!r || !path || *path!='/')return IFS_FS_INVALID;
    const char *base=path;
    for(const char *p=path;*p;++p)if(*p=='/')base=p+1;
    size_t bytes=strlen(base),prefix=(size_t)(base-path);
    if(!bytes || bytes>255 || (bytes==1 && *base=='.') ||
       (bytes==2 && !memcmp(base,"..",2)))return IFS_FS_INVALID;
    char *parent=allocate(r,prefix+1);
    if(!parent)return IFS_FS_NO_MEMORY;
    memcpy(parent,path,prefix);parent[prefix==1?1:prefix-1]=0;
    File dir;
    int rc=resolve_followed_directory(r,parent,&dir);
    release(r,parent);
    if(rc!=IFS_FS_OK)return rc;
    if(dir.tree.owner!=r->files.owner || dir.subvolume_stub)return IFS_FS_UNSUPPORTED;
    if(dir.inode.flags&BTRFS_INODE_WRITE_PROTECTED)return IFS_FS_ACCESS;
    if(dir.inode.flags&~(uint64_t)BTRFS_INODE_DIRECTORY_OPERATION_FLAGS)
        return IFS_FS_UNSUPPORTED;
    if((dir.inode.mode&0170000u)!=0040000u)return IFS_FS_INVALID;
    DirectorySearch d={.match=base,.length=(uint32_t)bytes};
    rc=range(r,dir.tree,dir.id,DIR_INDEX,dir_item,&d);
    if(rc!=IFS_FS_OK || !d.found)return rc==IFS_FS_OK?IFS_FS_NOT_FOUND:rc;
    if(d.location.type!=INODE_ITEM)return IFS_FS_UNSUPPORTED;
    File f=dir;
    rc=follow(r,&f,&d);
    if(rc!=IFS_FS_OK)return rc;
    if(f.inode.flags&((1u<<2)|(1u<<6)|(1u<<7)))return IFS_FS_ACCESS;
    BtrfsTransaction tx={0};
    rc=tx_open(&tx,r,0,true);
    if(rc!=IFS_FS_OK)goto done;
    uint8_t *leaf=tx.leaf[TX_FILE];uint32_t size;
    Key keys[]={{dir.id,DIR_ITEM,btrfs_name_hash((const uint8_t *)base,bytes)},
                {dir.id,DIR_INDEX,d.sequence},{f.id,12,dir.id}};
    for(unsigned i=0;i<3;++i) {
        rc=tx_unlink_record(&tx,keys[i],base,bytes,f.id,d.sequence,false);
        if(rc!=IFS_FS_OK)goto done;
    }
    rc=tx_drop_link_target(&tx,f);
    if(rc!=IFS_FS_OK)goto done;
    uint8_t *item=tx_find(leaf,(Key){dir.id,INODE_ITEM,0},&size);
    if(!item || size!=160 || le64(item+16)<2*bytes || le64(item+72)==UINT64_MAX) {
        rc=IFS_FS_CORRUPT;goto done;
    }
    infiltratr_store_le64(item+16,le64(item+16)-2*bytes);infiltratr_store_le64(item+8,tx.generation);
    infiltratr_store_le64(item+72,le64(item+72)+1);
    tx_store_time(item+124,(int64_t)tx.now);tx_store_time(item+136,(int64_t)tx.now);
    rc=tx_publish(&tx);
done:
    tx_close(&tx);
    return rc;
}

typedef struct {
    File parent;
    const char *name;
    size_t length;
    DirectorySearch entry;
} TxPath;

static int tx_path(BtrfsReader *r,const char *path,TxPath *out)
{
    if(!path || *path!='/')return IFS_FS_INVALID;
    const char *name=path;
    for(const char *p=path;*p;++p)if(*p=='/')name=p+1;
    size_t length=strlen(name),prefix=(size_t)(name-path);
    if(!length || length>255 || (length==1 && *name=='.') ||
       (length==2 && !memcmp(name,"..",2)))return IFS_FS_INVALID;
    char *parent=allocate(r,prefix+1);
    if(!parent)return IFS_FS_NO_MEMORY;
    memcpy(parent,path,prefix);parent[prefix==1?1:prefix-1]=0;
    int rc=resolve_followed_directory(r,parent,&out->parent);
    release(r,parent);
    if(rc!=IFS_FS_OK)return rc;
    if((out->parent.inode.mode&0170000u)!=0040000u)return IFS_FS_INVALID;
    if(out->parent.tree.owner!=r->files.owner || out->parent.subvolume_stub)
        return IFS_FS_UNSUPPORTED;
    if(out->parent.inode.flags&~(uint64_t)BTRFS_INODE_DIRECTORY_OPERATION_FLAGS)
        return IFS_FS_UNSUPPORTED;
    out->name=name;out->length=length;
    out->entry=(DirectorySearch){.match=name,.length=(uint32_t)length};
    return range(r,out->parent.tree,out->parent.id,DIR_INDEX,dir_item,&out->entry);
}

static int tx_parent_delta(BtrfsTransaction *tx,uint64_t id,int delta)
{
    uint32_t size;
    uint8_t *p=tx_find(tx->leaf[TX_FILE],(Key){id,INODE_ITEM,0},&size);
    if(!p || size!=160 || le64(p+72)==UINT64_MAX)return IFS_FS_CORRUPT;
    uint64_t old=le64(p+16);
    if((delta<0 && old<(uint64_t)(-delta)) || (delta>0 && (uint64_t)delta>UINT64_MAX-old))
        return IFS_FS_CORRUPT;
    infiltratr_store_le64(p+16,old+delta);infiltratr_store_le64(p+8,tx->generation);
    infiltratr_store_le64(p+72,le64(p+72)+1);
    tx_store_time(p+124,(int64_t)tx->now);tx_store_time(p+136,(int64_t)tx->now);
    return IFS_FS_OK;
}
static int tx_check_ancestry(uint8_t *leaf,uint64_t root,uint64_t moved,uint64_t parent)
{
    uint32_t count=le32(leaf+96);
    for(uint32_t depth=0;depth<=count;++depth) {
        if(parent==moved)return IFS_FS_INVALID;
        if(parent==root)return IFS_FS_OK;
        uint32_t index=btrfs_slot_index(leaf,parent,12,0);
        if(index==count)return IFS_FS_CORRUPT;
        Key ref=disk_key(leaf+101+25*index);
        if(ref.id!=parent || ref.type!=12)return IFS_FS_UNSUPPORTED;
        parent=ref.offset;
    }
    return IFS_FS_CORRUPT;
}
int btrfs_reader_rename(BtrfsReader *r,const char *old_path,const char *new_path)
{
    TxPath from,to;
    int rc=tx_path(r,old_path,&from);
    if(rc!=IFS_FS_OK || !from.entry.found)return rc==IFS_FS_OK?IFS_FS_NOT_FOUND:rc;
    rc=tx_path(r,new_path,&to);
    if(rc!=IFS_FS_OK)return rc;
    if(from.entry.location.type!=INODE_ITEM)return IFS_FS_UNSUPPORTED;
    File f=from.parent;
    rc=follow(r,&f,&from.entry);
    if(rc!=IFS_FS_OK)return rc;
    if(f.inode.flags&((1u<<2)|(1u<<6)|(1u<<7)))return IFS_FS_ACCESS;
    File replaced={0};bool replacing=false;
    if(to.entry.found) {
        if(to.entry.location.type==INODE_ITEM && to.entry.location.id==f.id)return IFS_FS_OK;
        if(to.entry.location.type!=INODE_ITEM)return IFS_FS_UNSUPPORTED;
        replaced=to.parent;
        rc=follow(r,&replaced,&to.entry);
        if(rc!=IFS_FS_OK)return rc;
        if(replaced.inode.flags&BTRFS_INODE_WRITE_PROTECTED)return IFS_FS_ACCESS;
        bool source_dir=(f.inode.mode&0170000u)==0040000u;
        bool target_dir=(replaced.inode.mode&0170000u)==0040000u;
        if(source_dir!=target_dir)return IFS_FS_INVALID;
        if(target_dir && replaced.inode.size)return IFS_FS_ACCESS;
        replacing=true;
    }
    if(from.parent.inode.flags&BTRFS_INODE_WRITE_PROTECTED ||
       to.parent.inode.flags&(BTRFS_INODE_READONLY|BTRFS_INODE_IMMUTABLE) ||
       (replacing && (to.parent.inode.flags&BTRFS_INODE_APPEND)))
        return IFS_FS_ACCESS;
    BtrfsTransaction tx={0};
    rc=tx_open(&tx,r,0,false);
    if(rc!=IFS_FS_OK)goto done;
    uint8_t *leaf=tx.leaf[TX_FILE],*p;
    if((f.inode.mode&0170000u)==0040000u) {
        rc=tx_check_ancestry(leaf,r->root_inode,f.id,to.parent.id);
        if(rc!=IFS_FS_OK)goto done;
    }
    uint64_t seq=replacing?to.entry.sequence:from.entry.sequence;
    if(!replacing && from.parent.id!=to.parent.id) {
        seq=2;
        uint32_t end=btrfs_slot_index(leaf,to.parent.id,DIR_INDEX+1,0);
        if(end) {
            Key prev=disk_key(leaf+101+25*(end-1));
            if(prev.id==to.parent.id && prev.type==DIR_INDEX) {
                if(prev.offset==UINT64_MAX){rc=IFS_FS_NO_SPACE;goto done;}
                seq=prev.offset+1;
            }
        }
    }
    Key oldkeys[]={{from.parent.id,DIR_ITEM,btrfs_name_hash((const uint8_t *)from.name,from.length)},
                   {from.parent.id,DIR_INDEX,from.entry.sequence},{f.id,12,from.parent.id}};
    for(unsigned i=0;i<3;++i) {
        rc=tx_unlink_record(&tx,oldkeys[i],from.name,from.length,f.id,from.entry.sequence,false);
        if(rc!=IFS_FS_OK)goto done;
    }
    if(replacing) {
        Key replaced_keys[]={
            {to.parent.id,DIR_ITEM,btrfs_name_hash((const uint8_t *)to.name,to.length)},
            {to.parent.id,DIR_INDEX,to.entry.sequence},
            {replaced.id,12,to.parent.id}};
        for(unsigned i=0;i<3;++i) {
            rc=tx_unlink_record(&tx,replaced_keys[i],to.name,to.length,replaced.id,
                                to.entry.sequence,false);
            if(rc!=IFS_FS_OK)goto done;
        }
        rc=tx_drop_link_target(&tx,replaced);
        if(rc!=IFS_FS_OK)goto done;
    }
    rc=tx_append_record(&tx,(Key){f.id,12,to.parent.id},10+(uint32_t)to.length,&p);
    if(rc!=IFS_FS_OK)goto done;
    infiltratr_store_le64(p,seq);infiltratr_store_le16(p+8,(uint16_t)to.length);
    memcpy(p+10,to.name,to.length);
    Key keys[]={{to.parent.id,DIR_ITEM,btrfs_name_hash((const uint8_t *)to.name,to.length)},
                {to.parent.id,DIR_INDEX,seq}};
    for(unsigned i=0;i<2;++i) {
        rc=i?tx_insert(&tx,TX_FILE,keys[i],30+(uint32_t)to.length,&p):
             tx_append_record(&tx,keys[i],30+(uint32_t)to.length,&p);
        if(rc!=IFS_FS_OK)goto done;
        infiltratr_store_le64(p,f.id);p[8]=INODE_ITEM;
        infiltratr_store_le64(p+17,tx.generation);infiltratr_store_le16(p+27,(uint16_t)to.length);
        p[29]=from.entry.type;memcpy(p+30,to.name,to.length);
    }
    if(replacing && from.parent.id==to.parent.id)
        rc=tx_parent_delta(&tx,from.parent.id,-2*(int)from.length);
    else if(replacing)
        rc=tx_parent_delta(&tx,from.parent.id,-2*(int)from.length);
    else if(from.parent.id==to.parent.id)
        rc=tx_parent_delta(&tx,from.parent.id,2*((int)to.length-(int)from.length));
    else {
        rc=tx_parent_delta(&tx,from.parent.id,-2*(int)from.length);
        if(rc==IFS_FS_OK)rc=tx_parent_delta(&tx,to.parent.id,2*(int)to.length);
    }
    if(rc!=IFS_FS_OK)goto done;
    uint32_t size;
    p=tx_find(leaf,(Key){f.id,INODE_ITEM,0},&size);
    if(!p || size!=160 || le64(p+72)==UINT64_MAX){rc=IFS_FS_CORRUPT;goto done;}
    infiltratr_store_le64(p+8,tx.generation);infiltratr_store_le64(p+72,le64(p+72)+1);
    tx_store_time(p+124,(int64_t)tx.now);
    rc=tx_publish(&tx);
done:
    tx_close(&tx);
    return rc;
}

static int tx_acl_mode(const uint8_t *data,uint32_t bytes,uint32_t *mode)
{
    if(bytes<28 || (bytes-4)%8 || le32(data)!=2)return IFS_FS_INVALID;
    unsigned previous=0,seen=0,owner=0,group=0,mask=0,other=0;
    uint32_t last_id=0;
    for(uint32_t i=4;i<bytes;i+=8) {
        unsigned tag=le16(data+i),perm=le16(data+i+2);
        uint32_t id=le32(data+i+4);
        bool named=tag==2 || tag==8;
        if((tag!=1 && tag!=2 && tag!=4 && tag!=8 && tag!=16 && tag!=32) ||
           perm>7 || tag<previous || (!named && (seen&tag)) ||
           (named ? id==UINT32_MAX || (tag==previous && id<=last_id) : id!=UINT32_MAX))
            return IFS_FS_INVALID;
        seen|=tag;previous=tag;last_id=id;
        if(tag==1)owner=perm;
        if(tag==4)group=perm;
        if(tag==16)mask=perm;
        if(tag==32)other=perm;
    }
    if((seen&37)!=37 || ((seen&10) && !(seen&16)))return IFS_FS_INVALID;
    *mode=(*mode&~0777u)|(owner<<6)|((seen&16?mask:group)<<3)|other;
    return IFS_FS_OK;
}

int btrfs_reader_set_xattr(BtrfsReader *r,const char *path,const char *key,
                           const void *data,uint32_t bytes,uint32_t flags)
{
    if(!r || !key || (bytes && !data) || flags>2)return IFS_FS_INVALID;
    size_t n=strlen(key);
    if(!n || n>255 || bytes>UINT16_MAX)return IFS_FS_INVALID;
    bool access=!strcmp(key,"system.posix_acl_access"), def=!strcmp(key,"system.posix_acl_default");
    bool property=!strcmp(key,compression_key);
    /* POSIX ACL payloads cannot be empty. Common's ACL setter therefore
     * uses an empty value to remove the native ACL, matching the existing
     * empty compression-property reset without taking that meaning away
     * from ordinary user xattrs, where zero-length values are valid. */
    bool delete_request=!bytes && (access || def || property);
    bool erase=delete_request;
    int policy=property?tx_compression_value(data,bytes):0;
    if(property && policy<0)return IFS_FS_INVALID;
    if(!access && !def && !property && !(n>5 && !memcmp(key,"user.",5)) &&
       !(n>8 && !memcmp(key,"trusted.",8)) && !(n>9 && !memcmp(key,"security.",9)))
        return IFS_FS_UNSUPPORTED;
    File f;
    int rc=resolve_followed_target(r,path,&f);
    if(rc!=IFS_FS_OK)return rc;
    if(f.subvolume_stub || f.tree.owner!=r->files.owner)return IFS_FS_UNSUPPORTED;
    if(f.inode.flags&((1u<<2)|(1u<<6)|(1u<<7)))return IFS_FS_ACCESS;
    uint32_t mode=f.inode.mode;
    if(property && ((mode&0170000u)!=0100000u && (mode&0170000u)!=0040000u))return IFS_FS_INVALID;
    /* Linux treats every explicit compression option, including NOCOMPRESS,
     * as mutually exclusive with NOCOW. An empty value only removes the
     * existing native property and clears its compression-policy bits. */
    if(property && (f.inode.flags&3u) && bytes)return IFS_FS_UNSUPPORTED;
    if(access || def) {
        if((bytes && !data) || (def && (mode&0170000u)!=0040000u) ||
           (mode&0170000u)==0120000u)
            return IFS_FS_INVALID;
        if(bytes) {
            rc=tx_acl_mode(data,bytes,&mode);
            if(rc!=IFS_FS_OK)return rc;
            if(access) {
                bool extended=false;
                const uint8_t *acl=data;
                for(uint32_t i=4;i<bytes;i+=8) {
                    unsigned tag=le16(acl+i);
                    if(tag==2 || tag==8 || tag==16)extended=true;
                }
                /* The VFS represents a three-entry access ACL entirely in
                 * inode mode bits. Btrfs removes any old ACL xattr rather
                 * than retaining a redundant native record. */
                if(!extended)erase=true;
            }
        }
    }
    BtrfsTransaction tx={0};
    rc=tx_open(&tx,r,0,false);
    if(rc!=IFS_FS_OK)goto done;
    uint8_t *leaf=tx.leaf[TX_FILE],*p;
    Key hash={f.id,XATTR_ITEM,btrfs_name_hash((const uint8_t *)key,n)};
    uint32_t size=0,at=0,remove=0;
    p=tx_find(leaf,hash,&size);
    for(uint32_t pos=0;pos<size;) {
        if(size-pos<30){rc=IFS_FS_CORRUPT;goto done;}
        const uint8_t *v=p+pos;
        unsigned k=le16(v+27),value=le16(v+25);
        if(!k || k>255 || k+value>size-pos-30 || v[29]!=8 ||
           btrfs_name_hash(v+30,k)!=hash.offset){rc=IFS_FS_CORRUPT;goto done;}
        if(k==n && !memcmp(v+30,key,n)) {
            if(remove){rc=IFS_FS_CORRUPT;goto done;}
            at=pos;remove=30+k+value;
        }
        pos+=30+k+value;
    }
    if(delete_request && flags==1){rc=IFS_FS_INVALID;goto done;}
    if(delete_request && !remove){rc=IFS_FS_NOT_FOUND;goto done;}
    if(flags==1 && remove){rc=IFS_FS_EXISTS;goto done;}
    if(flags==2 && !remove){rc=IFS_FS_NOT_FOUND;goto done;}
    uint32_t keep=size-remove,append=erase?0:30+(uint32_t)n+bytes;
    if(keep+append>r->node-126){rc=IFS_FS_NO_SPACE;goto done;}
    uint8_t *saved=keep?allocate(r,keep):NULL;
    if(keep && !saved){rc=IFS_FS_NO_MEMORY;goto done;}
    if(keep) {
        memcpy(saved,p,at);
        memcpy(saved+at,p+at+remove,keep-at);
    }
    if(p)btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,hash.id,hash.type,hash.offset));
    if(keep+append)rc=tx_insert(&tx,TX_FILE,hash,keep+append,&p);
    else rc=IFS_FS_OK;
    if(rc==IFS_FS_OK && keep)memcpy(p,saved,keep);
    release(r,saved);
    if(rc!=IFS_FS_OK)goto done;
    if(append) {
        p+=keep;
        infiltratr_store_le64(p+17,tx.generation);infiltratr_store_le16(p+25,(uint16_t)bytes);
        infiltratr_store_le16(p+27,(uint16_t)n);p[29]=8;
        memcpy(p+30,key,n);if(bytes)memcpy(p+30+n,data,bytes);
    }
    p=tx_find(leaf,(Key){f.id,INODE_ITEM,0},&size);
    if(!p || size!=160 || le64(p+72)==UINT64_MAX){rc=IFS_FS_CORRUPT;goto done;}
    if(access)infiltratr_store_le32(p+52,mode);
    if(property) {
        uint64_t flags=le64(p+64)&~BTRFS_COMPRESSION_FLAGS;
        if(bytes)flags|=policy?BTRFS_COMPRESS:BTRFS_NO_COMPRESS;
        infiltratr_store_le64(p+64,flags);
        if(policy==2 || policy==3)infiltratr_store_le64(tx.super+188,
            le64(tx.super+188)|(policy==2?UINT64_C(8):UINT64_C(16)));
    }
    infiltratr_store_le64(p+8,tx.generation);infiltratr_store_le64(p+72,le64(p+72)+1);
    tx_store_time(p+124,(int64_t)tx.now);
    rc=tx_publish(&tx);
done:
    tx_close(&tx);
    return rc;
}

static int tx_share_extent(BtrfsTransaction *tx,Key file,const uint8_t *p,uint32_t length,
                           uint64_t source_root,uint64_t destination_root)
{
    if(length<21)return IFS_FS_CORRUPT;
    if(!p[20])return IFS_FS_OK;
    if(length!=53 || p[20]>2)return IFS_FS_CORRUPT;
    uint64_t at=le64(p+21),bytes=le64(p+29);
    if(!at)return !bytes && p[20]==1?IFS_FS_OK:IFS_FS_CORRUPT;
    if(le64(p+37)>file.offset)return IFS_FS_CORRUPT;
    Key key={at,168,bytes};
    uint32_t size;
    uint8_t *leaf=tx->leaf[TX_EXTENT],*refs=tx_find(leaf,key,&size);
    if(!refs || size<24 || le64(refs+16)!=1)return IFS_FS_UNSUPPORTED;
    uint8_t added[29]={178};
    infiltratr_store_le64(added+1,destination_root);infiltratr_store_le64(added+9,file.id);
    infiltratr_store_le64(added+17,file.offset-le64(p+37));infiltratr_store_le32(added+25,1);
    uint64_t hash=tx_ref_hash(added+1),count=0;
    uint32_t match=0;Key external={0};bool source=false;
    for(uint32_t pos=24;pos<size;) {
        uint32_t references,bytes;
        if(refs[pos]==178) {
            bytes=29;
            if(bytes>size-pos || !(references=le32(refs+pos+25)))
                return IFS_FS_UNSUPPORTED;
            if(!memcmp(refs+pos+1,added+1,24)) {
                if(match)return IFS_FS_CORRUPT;
                match=pos;
            }
            if(le64(refs+pos+1)==source_root &&
               !memcmp(refs+pos+9,added+9,16))source=true;
        } else if(refs[pos]==184) {
            bytes=13;
            if(bytes>size-pos || !(references=le32(refs+pos+9)))
                return IFS_FS_UNSUPPORTED;
        } else return IFS_FS_UNSUPPORTED;
        if(count>UINT64_MAX-references)return IFS_FS_CORRUPT;
        count+=references;pos+=bytes;
    }
    for(uint32_t i=0;i<le32(leaf+96);++i) {
        uint8_t *slot=leaf+101+25*i;Key candidate=disk_key(slot);
        if(candidate.id!=at || (candidate.type!=178 && candidate.type!=184))continue;
        uint32_t bytes=le32(slot+21),references;
        uint8_t *item=leaf+101+le32(slot+17);
        if(candidate.type==178) {
            if(bytes!=28 || !(references=le32(item+24)))return IFS_FS_UNSUPPORTED;
            if(!memcmp(item,added+1,24)) {
                if(external.type)return IFS_FS_CORRUPT;
                external=candidate;
            }
            if(le64(item)==source_root && !memcmp(item+8,added+9,16))source=true;
        } else {
            if(bytes!=4 || !(references=le32(item)))return IFS_FS_UNSUPPORTED;
        }
        if(count>UINT64_MAX-references)return IFS_FS_CORRUPT;
        count+=references;
    }
    if(!source || count!=le64(refs))return IFS_FS_UNSUPPORTED;
    if(count==UINT64_MAX)return IFS_FS_NO_SPACE;
    if(match && external.type)return IFS_FS_CORRUPT;
    if(match) {
        if(le32(refs+match+25)==UINT32_MAX)return IFS_FS_NO_SPACE;
        infiltratr_store_le32(refs+match+25,le32(refs+match+25)+1);
        infiltratr_store_le64(refs,count+1);
        return IFS_FS_OK;
    }
    if(external.type) {
        uint8_t *item=tx_find(leaf,external,&size);
        if(!item || size!=28)return IFS_FS_CORRUPT;
        uint32_t references=le32(item+24);
        if(references==UINT32_MAX)return IFS_FS_NO_SPACE;
        infiltratr_store_le32(item+24,references+1);
    } else {
        Key refkey={at,178,hash};uint8_t *item;
        while(tx_find(leaf,refkey,&size)) {
            if(refkey.offset==UINT64_MAX)return IFS_FS_NO_SPACE;
            ++refkey.offset;
        }
        int rc=tx_insert(tx,TX_EXTENT,refkey,28,&item);
        if(rc!=IFS_FS_OK)return rc;
        memcpy(item,added+1,28);
    }
    refs=tx_find(leaf,key,&size);
    if(!refs)return IFS_FS_CORRUPT;
    infiltratr_store_le64(refs,count+1);
    return IFS_FS_OK;
}

int btrfs_reader_create_snapshot(BtrfsReader *r,const char *label,uint64_t *out)
{
    if(!r || !out || !label)return IFS_FS_INVALID;
    *out=0;
    size_t n=strlen(label);
    if(!n || n>255 || strchr(label,'/') || !strcmp(label,".") || !strcmp(label,".."))
        return IFS_FS_INVALID;
    Inode parent;
    int rc=inode(r,r->files,r->root_inode,&parent);
    if(rc!=IFS_FS_OK)return rc;
    if((parent.mode&0170000u)!=0040000u)return IFS_FS_ACCESS;
    if(parent.flags&(BTRFS_INODE_READONLY|BTRFS_INODE_IMMUTABLE))return IFS_FS_ACCESS;
    if(parent.flags&~(uint64_t)BTRFS_INODE_DIRECTORY_OPERATION_FLAGS)
        return IFS_FS_UNSUPPORTED;
    DirectorySearch search={.match=label,.length=(uint32_t)n};
    rc=range(r,r->files,r->root_inode,DIR_INDEX,dir_item,&search);
    if(rc!=IFS_FS_OK || search.found)return rc==IFS_FS_OK?IFS_FS_EXISTS:rc;
    uint32_t reserve=r->node;
    if(r->files.level) {
        if(r->files.level!=1)return IFS_FS_UNSUPPORTED;
        uint8_t *index=NULL;uint32_t children;
        rc=load_node(r,r->files,NULL,NULL,&index,&children);
        release(r,index);
        if(rc!=IFS_FS_OK)return rc;
        if(!children || children>=UINT32_MAX/r->node)return IFS_FS_CORRUPT;
        reserve=(children+1u)*r->node;
    }
    BtrfsTransaction tx={.snapshot=true};
    rc=tx_open(&tx,r,reserve,true);
    if(rc!=IFS_FS_OK)goto done;
    uint8_t uuid[16];
    rc=ifs_fs_host_random_bytes_v2(&r->host,uuid,sizeof(uuid));
    if(rc!=IFS_FS_OK)goto done;
    uuid[6]=(uuid[6]&15u)|64u;uuid[8]=(uuid[8]&63u)|128u;
    uint8_t *roots=tx.leaf[TX_ROOT],*file=tx.leaf[TX_FILE],*item;
    uint64_t id=255,sequence=2;
    for(unsigned i=0;i<le32(roots+96);++i) {
        Key k=disk_key(roots+101+25*i);
        if(k.id>=256 && k.id<=UINT64_MAX-255 && k.id>id)id=k.id;
    }
    if(id==UINT64_MAX-255){rc=IFS_FS_NO_SPACE;goto done;}
    ++id;
    for(unsigned i=0;i<le32(file+96);++i) {
        uint8_t *slot=file+101+25*i;
        Key k=disk_key(slot);
        if(k.type==EXTENT_DATA) {
            rc=tx_share_extent(&tx,k,file+101+le32(slot+17),le32(slot+21),
                               r->files.owner,id);
            if(rc!=IFS_FS_OK)goto done;
        }
        if(k.id==r->root_inode && k.type==DIR_INDEX && k.offset>=sequence) {
            if(k.offset==UINT64_MAX){rc=IFS_FS_NO_SPACE;goto done;}
            sequence=k.offset+1;
        }
    }
    uint64_t at=tx.data_fresh;uint8_t snapshot_level;uint32_t snapshot_blocks,size;
    rc=tx_pack_snapshot(&tx,id,&snapshot_level,&snapshot_blocks);
    if(rc!=IFS_FS_OK)goto done;
    item=tx_find_root(roots,r->files.owner,NULL,&size);
    if(!item || size!=439){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint8_t parent_uuid[16]={0};
    if(!memcmp(item+247,parent_uuid,16) || le64(item+160)!=le64(item+239)) {
        rc=IFS_FS_UNSUPPORTED;goto done;
    }
    memcpy(parent_uuid,item+247,16);
    infiltratr_store_le64(item+200,tx.generation);
    uint8_t root_item[439];memcpy(root_item,item,sizeof(root_item));
    infiltratr_store_le64(root_item+160,tx.generation);infiltratr_store_le64(root_item+239,tx.generation);
    infiltratr_store_le64(root_item+176,at);
    infiltratr_store_le64(root_item+192,(uint64_t)snapshot_blocks*r->node);
    infiltratr_store_le64(root_item+208,1);root_item[238]=snapshot_level;
    memcpy(root_item+247,uuid,16);memcpy(root_item+263,parent_uuid,16);
    /* The local snapshot has a distinct identity and no receive stream. */
    memset(root_item+279,0,16);memset(root_item+311,0,16);memset(root_item+351,0,24);
    infiltratr_store_le64(root_item+303,tx.generation);tx_store_time(root_item+339,(int64_t)tx.now);
    rc=tx_insert(&tx,TX_ROOT,(Key){id,ROOT_ITEM,tx.generation},439,&item);
    if(rc!=IFS_FS_OK)goto done;
    memcpy(item,root_item,439);
    Key refs[]={{id,ROOT_BACKREF,r->files.owner},{r->files.owner,156,id}};
    for(unsigned i=0;i<2;++i) {
        rc=tx_insert(&tx,TX_ROOT,refs[i],18+(uint32_t)n,&item);
        if(rc!=IFS_FS_OK)goto done;
        infiltratr_store_le64(item,r->root_inode);infiltratr_store_le64(item+8,sequence);
        infiltratr_store_le16(item+16,(uint16_t)n);memcpy(item+18,label,n);
    }
    rc=tx_insert(&tx,TX_UUID,(Key){le64(uuid),251,le64(uuid+8)},8,&item);
    if(rc!=IFS_FS_OK)goto done;
    infiltratr_store_le64(item,id);
    Key names[]={{r->root_inode,DIR_ITEM,btrfs_name_hash((const uint8_t *)label,n)},
                 {r->root_inode,DIR_INDEX,sequence}};
    for(unsigned i=0;i<2;++i) {
        rc=i?tx_insert(&tx,TX_FILE,names[i],30+(uint32_t)n,&item):
             tx_append_record(&tx,names[i],30+(uint32_t)n,&item);
        if(rc!=IFS_FS_OK)goto done;
        infiltratr_store_le64(item,id);item[8]=ROOT_ITEM;infiltratr_store_le64(item+9,UINT64_MAX);
        infiltratr_store_le64(item+17,tx.generation);infiltratr_store_le16(item+27,(uint16_t)n);
        item[29]=2;memcpy(item+30,label,n);
    }
    rc=tx_parent_delta(&tx,r->root_inode,(int)(2*n));
    if(rc==IFS_FS_OK)rc=tx_publish(&tx);
    if(rc==IFS_FS_OK)*out=id;
done:
    tx_close(&tx);
    return rc;
}

static int tx_erase(BtrfsTransaction *tx,unsigned tree,Key key)
{
    uint8_t *leaf=tx->leaf[tree];uint32_t size;
    if(!tx_find(leaf,key,&size))return IFS_FS_CORRUPT;
    btrfs_leaf_remove(leaf,btrfs_slot_index(leaf,key.id,key.type,key.offset));
    return IFS_FS_OK;
}
static int tx_drop_snapshot_leaf(BtrfsTransaction *tx,const uint8_t *leaf,
                                 uint32_t count,uint64_t owner)
{
    for(uint32_t i=0;i<count;++i) {
        const uint8_t *slot=leaf+101+25*i;Key k=disk_key(slot);
        if(k.type!=EXTENT_DATA)continue;
        const uint8_t *extent=leaf+101+le32(slot+17);uint32_t size=le32(slot+21);
        if(size<21)return IFS_FS_CORRUPT;
        if(!extent[20])continue;
        if(size!=53)return IFS_FS_UNSUPPORTED;
        if(!le64(extent+21) && !le64(extent+29) && extent[20]==1)continue;
        int rc=tx_drop_file_allocation(tx,owner,k.id,k.offset,extent);
        if(rc!=IFS_FS_OK)return rc;
    }
    return IFS_FS_OK;
}
int btrfs_reader_delete_snapshot(BtrfsReader *r,uint64_t id)
{
    if(!r || id<256 || id>UINT64_MAX-255)return IFS_FS_INVALID;
    BtrfsTransaction tx={.snapshot=true};
    int rc=tx_open(&tx,r,0,true);
    uint8_t *snapshot=NULL,*snapshot_flat=NULL;
    if(rc!=IFS_FS_OK)goto done;
    uint8_t *roots=tx.leaf[TX_ROOT];
    Key rootkey;uint32_t size;
    uint8_t *item=tx_find_root(roots,id,&rootkey,&size),zero[16]={0};
    if(!item){rc=IFS_FS_NOT_FOUND;goto done;}
    if(!item || size!=439 || le64(item+208)!=1 || le32(item+216)!=1 ||
       item[238]>1 || le64(item+160)!=le64(item+239) ||
       !memcmp(item+263,zero,16) || memcmp(item+279,zero,16)){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint64_t snapshot_bytes=le64(item+192);
    Tree tree={le64(item+176),le64(item+160),id,item[238]};
    const Mapping *snapshot_group=tx_mapping(r,tree.logical,r->node,4u);
    if(!snapshot_group){rc=IFS_FS_UNSUPPORTED;goto done;}
    Key uuid_key={le64(item+247),251,le64(item+255)};
    item=tx_find(tx.leaf[TX_UUID],uuid_key,&size);
    if(!item || size!=8 || le64(item)!=id){rc=IFS_FS_CORRUPT;goto done;}
    Key back={id,ROOT_BACKREF,r->files.owner},forward={r->files.owner,156,id};
    uint32_t fwd_bytes;
    uint8_t *link=tx_find(roots,back,&size),*fwd=tx_find(roots,forward,&fwd_bytes);
    if(!link || size<19 || size>273 || le16(link+16)!=size-18 || !fwd ||
       fwd_bytes!=size || memcmp(link,fwd,size)){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint64_t parent=le64(link),seq=le64(link+8);
    uint32_t n=size-18;
    char name[256];memcpy(name,link+18,n);name[n]=0;
    uint8_t *parent_item=tx_find(tx.leaf[TX_FILE],(Key){parent,INODE_ITEM,0},&size);
    if(!parent_item || size!=160){rc=IFS_FS_CORRUPT;goto done;}
    uint64_t parent_flags=le64(parent_item+64);
    if(parent_flags&BTRFS_INODE_WRITE_PROTECTED){rc=IFS_FS_ACCESS;goto done;}
    if(parent_flags&~(uint64_t)BTRFS_INODE_DIRECTORY_OPERATION_FLAGS) {
        rc=IFS_FS_UNSUPPORTED;goto done;
    }
    for(unsigned i=0;i<le32(roots+96);++i) {
        Key k=disk_key(roots+101+25*i);
        if(k.id==id && ((k.type==ROOT_BACKREF && k.offset!=r->files.owner) || k.type==156 ||
           (k.type==ROOT_ITEM && k.offset!=rootkey.offset))){rc=IFS_FS_UNSUPPORTED;goto done;}
    }
    uint32_t count;
    rc=load_node(r,tree,NULL,NULL,&snapshot,&count);
    if(rc!=IFS_FS_OK)goto done;
    if(!filesystem_tree_owner(le64(snapshot+88))){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint32_t snapshot_capacity;
    rc=tx_flatten_tree(r,tree,&snapshot_flat,&snapshot_capacity);
    if(rc!=IFS_FS_OK)goto done;
    rc=tx_normalize_tree_backrefs(&tx,tree,snapshot_flat);
    if(rc!=IFS_FS_OK)goto done;
    uint32_t snapshot_blocks=1;
    if(!tree.level)rc=tx_drop_snapshot_leaf(&tx,snapshot,count,id);
    else {
        if(!count){rc=IFS_FS_CORRUPT;goto done;}
        snapshot_blocks=count+1u;
        for(uint32_t i=0;rc==IFS_FS_OK && i<count;++i) {
            uint8_t *slot=snapshot+101+33*i,*child=NULL;Key first=disk_key(slot),limit;
            Tree branch={le64(slot+17),le64(slot+25),id,0};uint32_t records;
            const Mapping *group=tx_mapping(r,branch.logical,r->node,4u);
            if(!group){rc=IFS_FS_UNSUPPORTED;break;}
            if(i+1<count)limit=disk_key(slot+33);
            rc=load_node(r,branch,&first,i+1<count?&limit:NULL,&child,&records);
            if(rc==IFS_FS_OK && !filesystem_tree_owner(le64(child+88)))
                rc=IFS_FS_CORRUPT;
            if(rc==IFS_FS_OK)rc=tx_drop_snapshot_leaf(&tx,child,records,id);
            bool freed=false;
            if(rc==IFS_FS_OK)rc=tx_drop_metadata_item(&tx,branch,&first,id,
                                                       tree.logical,&freed);
            if(rc==IFS_FS_OK && freed)rc=tx_group_delta(&tx,group,r->node,false);
            release(r,child);
        }
    }
    if(rc!=IFS_FS_OK)goto done;
    if(snapshot_bytes!=(uint64_t)snapshot_blocks*r->node){rc=IFS_FS_CORRUPT;goto done;}
    Key first;const Key *first_ptr=NULL;bool root_freed;
    if(count){first=disk_key(snapshot+101);first_ptr=&first;}
    rc=tx_drop_metadata_item(&tx,tree,first_ptr,id,0,&root_freed);
    if(rc!=IFS_FS_OK)goto done;
    Key names[]={{parent,DIR_ITEM,btrfs_name_hash((const uint8_t *)name,n)},
                 {parent,DIR_INDEX,seq}};
    for(unsigned i=0;i<2;++i) {
        rc=tx_unlink_record(&tx,names[i],name,n,id,seq,true);
        if(rc!=IFS_FS_OK)goto done;
    }
    rc=tx_parent_delta(&tx,parent,-2*(int)n);
    if(rc==IFS_FS_OK)rc=tx_erase(&tx,TX_UUID,uuid_key);
    if(rc==IFS_FS_OK)rc=tx_erase(&tx,TX_ROOT,back);
    if(rc==IFS_FS_OK)rc=tx_erase(&tx,TX_ROOT,forward);
    if(rc==IFS_FS_OK)rc=tx_erase(&tx,TX_ROOT,rootkey);
    if(rc!=IFS_FS_OK)goto done;
    rc=root_freed?tx_group_delta(&tx,snapshot_group,r->node,false):IFS_FS_OK;
    if(rc!=IFS_FS_OK)goto done;
    rc=tx_publish(&tx);
done:
    release(r,snapshot_flat);release(r,snapshot);tx_close(&tx);
    return rc;
}

struct BtrfsPlan {
    uint64_t generation;
    size_t count,done;
    bool executed;
    Relocation files[];
};
static int tx_map_count(BtrfsReader *r,File file,uint64_t *runs,bool *preallocated)
{
    FileMap m={.size=file.inode.size};
    int rc=walk_file_map(r,file,&m);
    if(rc!=IFS_FS_OK)return rc;
    if(m.logical!=m.size) {
        if(!r->implicit_holes)return IFS_FS_CORRUPT;
        finish_map_run(&m);m.logical=m.size;
    }
    finish_map_run(&m);
    *runs=m.index;
    *preallocated=m.preallocated;
    return IFS_FS_OK;
}
static int tx_file_digest(BtrfsReader *r,File f,uint8_t digest[32])
{
    /* Verification hashes the logical file, including holes, without
     * allocating the complete file a second time. Every read retains the
     * normal native extent checksum and decompression checks. */
    enum { DIGEST_WINDOW=65536 };
    if(!f.inode.size || f.inode.size>UINT64_MAX/8u)return IFS_FS_UNSUPPORTED;
    uint32_t capacity=f.inode.size<DIGEST_WINDOW?(uint32_t)f.inode.size:DIGEST_WINDOW;
    uint8_t *data=allocate(r,capacity);
    if(!data)return IFS_FS_NO_MEMORY;
    int rc=IFS_FS_OK;
    if(f.inode.size<=DIGEST_WINDOW) {
        rc=read_contents(r,&f,0,data,capacity);
        if(rc==IFS_FS_OK)btrfs_sha256(data,capacity,digest);
    } else {
        uint32_t state[]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                          0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
        uint8_t final[64]={0};
        unsigned tail=0;
        for(uint64_t offset=0;offset<f.inode.size;) {
            if(r->host.cancelled && r->host.cancelled(r->host.context)) {
                rc=IFS_FS_BUSY;break;
            }
            uint64_t remaining=f.inode.size-offset;
            uint32_t n=remaining<capacity?(uint32_t)remaining:capacity;
            rc=read_contents(r,&f,offset,data,n);
            if(rc!=IFS_FS_OK)break;
            uint32_t pos=0;
            for(;n-pos>=64u;pos+=64u)sha256_block(state,data+pos);
            tail=n-pos;
            if(tail)memcpy(final,data+pos,tail);
            offset+=n;
        }
        if(rc==IFS_FS_OK) {
            final[tail]=0x80;
            if(tail>=56u) {
                sha256_block(state,final);memset(final,0,sizeof(final));
            }
            infiltratr_store_be64(final+56,f.inode.size*8u);
            sha256_block(state,final);
            for(unsigned i=0;i<8;++i)infiltratr_store_be32(digest+4*i,state[i]);
        }
    }
    release(r,data);
    return rc;
}
int btrfs_reader_plan(BtrfsReader *r,const char *path,uint32_t policy,BtrfsPlan **out)
{
    if(!out || !r || !path)return IFS_FS_INVALID;
    *out=NULL;
    /* The normal transaction path already collects and repacks level-one
     * file trees. Permit those trees for planning and execution as well;
     * tx_open still validates every child and the allocation backrefs. */
    if((policy && policy!=10u) || r->files.level>1 || !filesystem_tree_owner(r->files.owner))
        return IFS_FS_UNSUPPORTED;
    bool whole=!strcmp(path,"/");
    File target;
    int rc=whole?resolve_followed_target(r,path,&target):
                 resolve_open_target(r,path,false,&target);
    if(rc!=IFS_FS_OK)return rc;
    if(!whole && (target.tree.owner!=r->files.owner ||
       (target.inode.mode&0170000u)!=0100000u))
        return IFS_FS_UNSUPPORTED;
    /* Preflight metadata space and root ownership even for an empty volume.
     * This performs no writes and is valid on the consumer's read-only lease. */
    BtrfsTransaction tx={.planning=true};
    rc=tx_open(&tx,r,0,true);
    if(rc!=IFS_FS_OK){tx_close(&tx);return rc;}
    uint8_t *leaf=tx.leaf[TX_FILE];
    uint32_t count=le32(leaf+96);
    /* Keep the variable-sized plan allocation within the host size_t domain. */
    if((uint64_t)count*sizeof(Relocation)>SIZE_MAX-sizeof(BtrfsPlan)) {
        tx_close(&tx);return IFS_FS_NO_MEMORY;
    }
    BtrfsPlan *plan=allocate(r,sizeof(*plan)+(size_t)count*sizeof(Relocation));
    if(!plan){tx_close(&tx);return IFS_FS_NO_MEMORY;}
    *plan=(BtrfsPlan){.generation=r->generation};
    uint64_t required=0u;
    for(unsigned i=0;i<count;++i) {
        uint8_t *slot=leaf+101+25*i;
        Key k=disk_key(slot);
        if(k.type!=INODE_ITEM || (!whole && k.id!=target.id))continue;
        File f={.id=k.id,.tree=r->files};
        rc=read_inode(r,k,leaf+101+le32(slot+17),le32(slot+21),&f.inode);
        if(rc!=STOP)break;
        rc=IFS_FS_OK;
        if((f.inode.mode&0170000u)!=0100000u || !f.inode.size)continue;
        unsigned pos=btrfs_slot_index(leaf,k.id,EXTENT_DATA,0);
        if(pos<count) {
            uint8_t *entry=leaf+101+25*pos;Key extent=disk_key(entry);
            if(!policy && extent.id==k.id && extent.type==EXTENT_DATA && !extent.offset &&
               le32(entry+21)>=21 && !leaf[101+le32(entry+17)+20])continue;
        }
        uint64_t runs;bool preallocated;
        rc=tx_map_count(r,f,&runs,&preallocated);
        if(rc!=IFS_FS_OK)break;
        /* Moving an unwritten reservation as ordinary zero data would change
         * its native PREALLOC state and checksum semantics. Keep it visible
         * to MAP, but leave it out of relocation plans until a transaction
         * can recreate the reservation itself. */
        if(preallocated && policy){rc=IFS_FS_UNSUPPORTED;break;}
        if(preallocated || (!policy && runs<2))continue;
        rc=tx_change_data(r,f,0,NULL,0,false,true,true,NULL);
        if(rc!=IFS_FS_OK)break;
        Relocation *move=&plan->files[plan->count++];
        *move=(Relocation){.id=f.id,.size=f.inode.size};
        if(policy) {
            const uint64_t sectors=move->size/r->sector+(move->size%r->sector!=0u);
            const uint64_t extra=sectors/10u+(sectors%10u!=0u);
            if(sectors+extra>(UINT64_MAX-required)/r->sector){rc=IFS_FS_NO_SPACE;break;}
            move->destination=required;
            move->reserve=extra*r->sector;
            required+=(sectors+extra)*r->sector;
        }
        rc=tx_file_digest(r,f,move->digest);
        if(rc!=IFS_FS_OK)break;
    }
    if(rc==IFS_FS_OK && required) {
        /* Reserve one free run for the complete batch before the first
         * mutation. Subsequent per-file CoW commits use disjoint offsets.
         * Metadata allocations cannot occupy these data-only sectors. */
        rc=IFS_FS_UNSUPPORTED;
        for(size_t i=0;tx.chunk->flags==4u && i<r->mappings;++i) {
            const Mapping *m=&r->map[i];
            if(m->flags!=1u || m->stripes!=1u || m->stripe[0].device!=r->device)continue;
            uint64_t first=0;
            rc=tx_find_free_logical(&tx,m,required,&first);
            if(rc==IFS_FS_OK)rc=tx_growth_free(r,m,first,required);
            if(rc==IFS_FS_NO_SPACE)continue;
            if(rc==IFS_FS_OK) {
                for(size_t k=0;k<plan->count;++k)plan->files[k].destination+=first;
            }
            break;
        }
    }
    tx_close(&tx);
    if(rc==IFS_FS_OK)*out=plan;
    else release(r,plan);
    return rc;
}
int btrfs_reader_execute(BtrfsReader *r,BtrfsPlan *plan,uint64_t *moved)
{
    if(!plan || !moved)return IFS_FS_INVALID;
    *moved=0;
    if(r->generation!=plan->generation)return IFS_FS_BUSY;
    if((r->host.capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(r->host.capabilities&IFS_FS_HOST_EXCLUSIVE) || !(r->host.capabilities&IFS_FS_HOST_DURABLE))
        return IFS_FS_ACCESS;
    for(;plan->done<plan->count;++plan->done) {
        if(r->host.cancelled && r->host.cancelled(r->host.context))return IFS_FS_BUSY;
        Relocation *move=&plan->files[plan->done];
        File f={.id=move->id,.tree=r->files};
        int rc=inode(r,f.tree,f.id,&f.inode);
        if(rc!=IFS_FS_OK)return rc;
        if(f.inode.size!=move->size)return IFS_FS_CORRUPT;
        rc=tx_change_data(r,f,0,NULL,0,false,true,false,move);
        if(rc!=IFS_FS_OK)return rc;
        plan->generation=r->generation;
        *moved+=move->size;
    }
    plan->executed=true;
    return IFS_FS_OK;
}
int btrfs_reader_verify_plan(BtrfsReader *r,const BtrfsPlan *plan)
{
    if(!plan || !plan->executed)return IFS_FS_INVALID;
    if(r->generation!=plan->generation)return IFS_FS_BUSY;
    for(size_t i=0;i<plan->count;++i) {
        const Relocation *move=&plan->files[i];
        File f={.id=move->id,.tree=r->files};
        uint64_t runs;bool preallocated;uint8_t digest[32];
        int rc=inode(r,f.tree,f.id,&f.inode);
        if(rc!=IFS_FS_OK)return rc;
        if(f.inode.size!=move->size)return IFS_FS_CORRUPT;
        rc=tx_map_count(r,f,&runs,&preallocated);
        if(rc!=IFS_FS_OK || runs!=1 || preallocated)
            return rc==IFS_FS_OK?IFS_FS_CORRUPT:rc;
        if(move->reserve) {
            uint64_t bytes=(move->size+r->sector-1u)/r->sector*r->sector;
            const Mapping *m=tx_mapping(r,move->destination,bytes+move->reserve,1u);
            rc=tx_growth_free(r,m,move->destination+bytes,move->reserve);
            if(rc!=IFS_FS_OK)return rc;
            IfsFsExtentV2 extent={0};
            FileMap map={.size=move->size,.capacity=1u,.out=&extent};
            rc=walk_file_map(r,f,&map);
            if(rc!=IFS_FS_OK)return rc;
            finish_map_run(&map);
            if(map.count!=1 || extent.logical_offset || extent.length!=move->size ||
               extent.physical_offset!=m->stripe[0].physical+(move->destination-m->logical))
                return IFS_FS_CORRUPT;
        }
        rc=tx_file_digest(r,f,digest);
        if(rc!=IFS_FS_OK || memcmp(digest,move->digest,sizeof(digest)))
            return rc==IFS_FS_OK?IFS_FS_CORRUPT:rc;
    }
    return IFS_FS_OK;
}

/* Restore the live top-level tree from a read-only snapshot. Preserve its
 * directory attachment and root identity. File data stays shared until a
 * later file mutation replaces its reference in a separate transaction. */
int btrfs_reader_revert_snapshot(BtrfsReader *r,uint64_t id,uint32_t flags)
{
    if(!r || flags || id<256 || id>UINT64_MAX-255)return IFS_FS_INVALID;
    Inode parent;
    int rc=inode(r,r->files,r->root_inode,&parent);
    if(rc!=IFS_FS_OK)return rc;
    if(parent.flags&BTRFS_INODE_WRITE_PROTECTED)return IFS_FS_ACCESS;
    if(parent.flags&~(uint64_t)BTRFS_INODE_DIRECTORY_OPERATION_FLAGS)
        return IFS_FS_UNSUPPORTED;
    BtrfsTransaction tx={0};
    rc=tx_open(&tx,r,0,true);
    uint8_t *restored=NULL;
    if(rc!=IFS_FS_OK)goto done;
    uint8_t *roots=tx.leaf[TX_ROOT],*live=tx.leaf[TX_FILE];
    Root snap;
    rc=lookup_root(r,id,&snap);
    if(rc!=IFS_FS_OK)goto done;
    if(snap.tree.level>1 || snap.directory!=r->root_inode){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint32_t index,size;Key rootkey;
    uint8_t *item=tx_find_root(roots,id,&rootkey,&size);
    if(!item){rc=IFS_FS_NOT_FOUND;goto done;}
    uint8_t *source=tx_find_root(roots,r->files.owner,NULL,&index);
    if(rootkey.id!=id || rootkey.type!=ROOT_ITEM || !item || !source || size!=439 ||
       index!=439 || le64(item+208)!=1 || le32(item+216)!=1 ||
       le64(item+160)!=le64(item+239) || memcmp(item+263,source+247,16)) {
        rc=IFS_FS_UNSUPPORTED;goto done;
    }
    /* Other live child roots may be attached inside directories that this
     * operation would replace. Leave those layouts to a multi-root revert. */
    for(uint32_t i=0;i<le32(roots+96);++i) {
        Key k=disk_key(roots+101+25*i);
        if(k.id==r->files.owner && k.type==156 && k.offset!=id) {
            rc=IFS_FS_UNSUPPORTED;goto done;
        }
    }
    Key back={id,ROOT_BACKREF,r->files.owner};
    uint8_t *link=tx_find(roots,back,&size);
    if(!link || size<19 || size>273 || le16(link+16)!=size-18 ||
       le64(link)!=r->root_inode){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint32_t n=size-18;
    char name[256];memcpy(name,link+18,n);name[n]=0;
    uint64_t sequence=le64(link+8);
    uint32_t restored_capacity;
    rc=tx_flatten_tree(r,snap.tree,&restored,&restored_capacity);
    if(rc!=IFS_FS_OK)goto done;
    rc=tx_normalize_tree_backrefs(&tx,snap.tree,restored);
    if(rc!=IFS_FS_OK)goto done;
    uint32_t count=le32(restored+96);
    DirectorySearch collision={.match=name,.length=n};
    for(uint32_t i=0;i<count;++i) {
        uint8_t *slot=restored+101+25*i;
        Key k=disk_key(slot);
        uint8_t *data=restored+101+le32(slot+17);
        if(k.id==r->root_inode && k.type==DIR_INDEX) {
            rc=dir_item(r,k,data,le32(slot+21),&collision);
            if(rc!=IFS_FS_OK)goto done;
            if(collision.found || k.offset==sequence){rc=IFS_FS_EXISTS;goto done;}
        }
        if(k.type==EXTENT_DATA) {
            rc=tx_share_extent(&tx,k,data,le32(slot+21),id,r->files.owner);
            if(rc!=IFS_FS_OK)goto done;
        }
    }
    for(uint32_t i=0;i<le32(live+96);++i) {
        uint8_t *slot=live+101+25*i;Key k=disk_key(slot);
        if(k.type!=EXTENT_DATA)continue;
        uint8_t *data=live+101+le32(slot+17);
        if(le32(slot+21)<21){rc=IFS_FS_CORRUPT;goto done;}
        if(!data[20])continue;
        if(le32(slot+21)!=53){rc=IFS_FS_CORRUPT;goto done;}
        rc=tx_drop_file_allocation(&tx,r->files.owner,k.id,k.offset,data);
        if(rc!=IFS_FS_OK)goto done;
    }
    /* Keep the active root header so the CoW publisher validates its former
     * owner and allocation generation. Replace its flat record table with
     * the snapshot table; publication repartitions it into native leaves. */
    memcpy(restored,live,96);
    release(r,live);tx.leaf[TX_FILE]=restored;tx.file_capacity=restored_capacity;
    restored=NULL;
    Key names[]={{r->root_inode,DIR_ITEM,btrfs_name_hash((const uint8_t *)name,n)},
                 {r->root_inode,DIR_INDEX,sequence}};
    for(unsigned i=0;i<2;++i) {
        rc=i?tx_insert(&tx,TX_FILE,names[i],30+n,&item):tx_append_record(&tx,names[i],30+n,&item);
        if(rc!=IFS_FS_OK)goto done;
        infiltratr_store_le64(item,id);item[8]=ROOT_ITEM;infiltratr_store_le64(item+9,UINT64_MAX);
        infiltratr_store_le64(item+17,tx.generation);infiltratr_store_le16(item+27,(uint16_t)n);
        item[29]=2;memcpy(item+30,name,n);
    }
    rc=tx_parent_delta(&tx,r->root_inode,2*(int)n);
    if(rc==IFS_FS_OK)rc=tx_publish(&tx);
done:
    release(r,restored);tx_close(&tx);
    return rc;
}

int btrfs_reader_resize(BtrfsReader *r,uint64_t bytes,uint32_t flags)
{
    if(!r || flags || !bytes || bytes>r->host.volume_bytes || bytes%r->sector)
        return IFS_FS_INVALID;
    if((r->host.capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(r->host.capabilities&IFS_FS_HOST_EXCLUSIVE))return IFS_FS_ACCESS;
    if(r->expected_members!=1u)return IFS_FS_UNSUPPORTED;
    if(bytes==r->device_bytes)return IFS_FS_OK;
    if(bytes<r->used || r->device_bytes!=r->total)return IFS_FS_UNSUPPORTED;
    const uint64_t mirrors[]={65536,UINT64_C(64)<<20,UINT64_C(256)<<30};
    for(size_t i=0;i<r->mappings;++i) {
        const Mapping *m=&r->map[i];
        for(unsigned j=0;j<m->stripes;++j)
            if(m->stripe[j].physical>bytes || m->length>bytes-m->stripe[j].physical)
                return IFS_FS_NO_SPACE;
    }
    BtrfsTransaction tx={0};
    int rc=tx_open(&tx,r,0,false);
    if(rc!=IFS_FS_OK)goto done;
    Tree tree={le64(tx.super+88),le64(tx.super+164),3,tx.super[199]};
    if(tree.level>1){rc=IFS_FS_UNSUPPORTED;goto done;}
    const Mapping *system=NULL;
    for(size_t i=0;i<r->mappings;++i) {
        const Mapping *m=&r->map[i];
        const Stripe *primary=mapping_member(m,r->device);
        if(tree.logical<m->logical || tree.logical-m->logical>=m->length)continue;
        if(m->flags!=2 || m->stripes!=1 || !primary || m->logical<65536 ||
           primary->physical<(UINT64_C(1)<<20))break;
        system=m;
    }
    if(!system){rc=IFS_FS_UNSUPPORTED;goto done;}
    for(unsigned i=0;i<3;++i)
        if(system->stripe[0].physical<mirrors[i]+65536 &&
           mirrors[i]<system->stripe[0].physical+system->length)
            {rc=IFS_FS_UNSUPPORTED;goto done;}
    uint32_t count,size;
    rc=load_node(r,tree,NULL,NULL,&tx.chunk_leaf,&count);
    if(rc!=IFS_FS_OK)goto done;
    Key device_key={1,216,r->device},child_first={0},child_limit={0};
    Tree child_tree={0};uint8_t *child_slot=NULL,*device=NULL;bool child_limited=false;
    if(!tree.level)device=tx_find(tx.chunk_leaf,device_key,&size);
    else {
        if(!count){rc=IFS_FS_CORRUPT;goto done;}
        for(uint32_t i=0;i<count;++i) {
            uint8_t *slot=tx.chunk_leaf+101+33*i;Key first=disk_key(slot);
            if(order(first,device_key)>0)break;
            child_slot=slot;child_first=first;
            child_limited=i+1<count;
            if(child_limited)child_limit=disk_key(slot+33);
        }
        if(!child_slot || (child_limited && order(device_key,child_limit)>=0)) {
            rc=IFS_FS_CORRUPT;goto done;
        }
        child_tree=(Tree){le64(child_slot+17),le64(child_slot+25),3,0};
        uint32_t records;
        rc=load_node(r,child_tree,&child_first,child_limited?&child_limit:NULL,
                     &tx.chunk_child,&records);
        if(rc!=IFS_FS_OK)goto done;
        device=tx_find(tx.chunk_child,device_key,&size);
    }
    if(!device || size!=98 || memcmp(device,tx.super+201,98)){rc=IFS_FS_UNSUPPORTED;goto done;}
    if(tree.level && tx_mapping(r,child_tree.logical,r->node,2u)!=system) {
        rc=IFS_FS_UNSUPPORTED;goto done;
    }
    uint64_t start=system->logical,end=start+system->length,cursor=start,owned=0;
    uint8_t *extent=tx.leaf[TX_EXTENT];
    uint8_t *info=tx_find(tx.leaf[TX_FREE],(Key){start,198,system->length},&size);
    if(!info || size!=8){rc=IFS_FS_CORRUPT;goto done;}
    if(le32(info+4)&~1u){rc=IFS_FS_UNSUPPORTED;goto done;}
    /* Validate every free gap against the free-space tree before moving the
     * chunk root. The system chunk has no file allocations or mirror stripes. */
    for(unsigned i=0;i<=le32(extent+96);++i) {
        uint64_t next=end;
        if(i<le32(extent+96)) {
            uint8_t *slot=extent+101+25*i;Key k=disk_key(slot);
            if(k.id<start || k.id>=end || (k.type!=168 && k.type!=169))continue;
            bool metadata=k.type==169;
            if(k.type==168) {
                uint32_t item_size=le32(slot+21);
                uint8_t *item=extent+101+le32(slot+17);
                metadata=k.offset==r->node && item_size>=42 && le64(item+16)==2;
            }
            if(!metadata || k.id<cursor || k.id%r->sector || r->node>end-k.id) {
                rc=IFS_FS_UNSUPPORTED;goto done;
            }
            next=k.id;owned+=r->node;
        }
        if(next>cursor) {
            FreeSpaceRange range={.chunk=system,.cursor=cursor,.end=next,.previous=start};
            rc=walk(r,r->free_space,NULL,NULL,(Key){start,0,0},(Key){next-1,UINT8_MAX,UINT64_MAX},
                    false,confirm_free_item,&range);
            if(rc!=STOP){if(rc==IFS_FS_OK)rc=IFS_FS_CORRUPT;goto done;}
            uint64_t required=(tree.level+1u)*(uint64_t)r->node;
            if(!tx.chunk_address && next-cursor>=required)tx.chunk_address=cursor;
        }
        if(next<end)cursor=next+r->node;
    }
    if(!tx.chunk_address){rc=IFS_FS_NO_SPACE;goto done;}
    uint8_t *group=tx_find(tx_group_items(&tx),(Key){start,192,system->length},&size);
    if(!group || size!=24 || le64(group)!=owned || le64(group+8)!=256 ||
       le64(group+16)!=2){rc=IFS_FS_CORRUPT;goto done;}
    Key first;const Key *first_ptr=NULL;bool root_freed,child_freed=true;
    if(count){first=disk_key(tx.chunk_leaf+101);first_ptr=&first;}
    rc=tx_drop_metadata_item(&tx,tree,first_ptr,3,0,&root_freed);
    if(rc!=IFS_FS_OK)goto done;
    if(tree.level) {
        rc=tx_drop_metadata_item(&tx,child_tree,&child_first,3,tree.logical,
                                 &child_freed);
        if(rc!=IFS_FS_OK)goto done;
    }
    infiltratr_store_le64(device+8,bytes);
    if(tree.level) {
        tx.chunk_child_address=tx.chunk_address+r->node;
        infiltratr_store_le64(tx.chunk_child+48,tx.chunk_child_address);
        infiltratr_store_le64(tx.chunk_child+80,tx.generation);
        infiltratr_store_le64(child_slot+17,tx.chunk_child_address);
        infiltratr_store_le64(child_slot+25,tx.generation);
        rc=tx_add_metadata_item(&tx,tx.chunk_child_address,0,3,tx.chunk_child);
        if(rc==IFS_FS_OK && !child_freed)rc=tx_group_delta(&tx,system,r->node,true);
        if(rc!=IFS_FS_OK)goto done;
    }
    infiltratr_store_le64(tx.chunk_leaf+48,tx.chunk_address);
    infiltratr_store_le64(tx.chunk_leaf+80,tx.generation);
    rc=tx_add_metadata_item(&tx,tx.chunk_address,tree.level,3,tx.chunk_leaf);
    if(rc==IFS_FS_OK && !root_freed)rc=tx_group_delta(&tx,system,r->node,true);
    if(rc!=IFS_FS_OK)goto done;
    rc=tx_group_free_runs(&tx,system);
    if(rc!=IFS_FS_OK)goto done;
    tx.resize_bytes=bytes;
    rc=tx_publish(&tx);
done:
    tx_close(&tx);
    return rc;
}
