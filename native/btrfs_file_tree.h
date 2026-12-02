/* SPDX-License-Identifier: GPL-3.0-or-later
 * Repack edited file-tree items into Btrfs leaves and, when necessary,
 * publish their lowest keys and exact generations in a level-one root.
 */
static int tx_child_space(BtrfsTransaction *tx,uint64_t bytes)
{
    uint64_t reserved=tx->fresh+
        (tx->trees+tx->branch_reserved)*tx->r->node+
        (tx->data_chunk==tx->chunk?tx->data_bytes:0u);
    const Stripe *primary=mapping_member(tx->chunk,tx->r->device);
    if(!primary)return IFS_FS_CORRUPT;
    uint64_t base=primary->physical,logical=tx->chunk->logical;
    uint64_t cursor=base,end=base+tx->chunk->length;
    while(cursor<end) {
        IfsFsAllocationRangeV2 ranges[16];uint32_t count;
        int rc=btrfs_reader_allocation(tx->r,cursor,ranges,16,&count);
        if(rc!=IFS_FS_OK)return rc;
        if(!count)return IFS_FS_CORRUPT;
        for(unsigned i=0;i<count;++i) {
            cursor=ranges[i].physical_offset+ranges[i].length;
            if(ranges[i].state!=IFS_FS_SPACE_FREE)continue;
            uint64_t begin=logical+(ranges[i].physical_offset-base);
            uint64_t stop=begin+ranges[i].length;
            if(begin<reserved && stop>tx->fresh) {
                if(begin<tx->fresh && bytes<=tx->fresh-begin)stop=tx->fresh;
                else begin=reserved;
            }
            if(begin<stop && bytes<=stop-begin){tx->children_at=begin;return IFS_FS_OK;}
        }
    }
    return IFS_FS_NO_SPACE;
}

static int tx_child_refs(BtrfsTransaction *tx)
{
    for(unsigned i=0;i<tx->old_count;++i) {
        uint8_t *slot=tx->old_index+101+33*i;
        Tree child={le64(slot+17),le64(slot+25),tx->old[TX_FILE].owner,0};
        Key first=disk_key(slot);bool freed;
        const Mapping *old_group=tx_mapping(tx->r,child.logical,tx->r->node,2u);
        if(!old_group)return IFS_FS_UNSUPPORTED;
        int rc=tx_drop_metadata_item(tx,child,&first,tx->old[TX_FILE].owner,
                                     tx->old[TX_FILE].logical,&freed);
        if(rc!=IFS_FS_OK)return rc;
        rc=freed?tx_group_delta(tx,old_group,tx->r->node,false):IFS_FS_OK;
        if(rc!=IFS_FS_OK)return rc;
    }
    for(unsigned i=0;i<tx->child_count;++i) {
        uint64_t at=tx->children_at+i*(uint64_t)tx->r->node;
        uint8_t *block=tx->children+(size_t)i*tx->r->node;
        int rc=tx_add_metadata_item(tx,at,0,tx->old[TX_FILE].owner,block);
        if(rc!=IFS_FS_OK)return rc;
        rc=tx_group_delta(tx,tx->chunk,tx->r->node,true);
        if(rc!=IFS_FS_OK)return rc;
    }
    return IFS_FS_OK;
}

/* Serialize the transaction's flattened live records as a private snapshot
 * tree. Snapshot metadata is copied, never shared: only file data extents keep
 * native cross-root references. The root block is first in the contiguous
 * payload, followed by level-zero children when an index is required. */
static int tx_pack_snapshot(BtrfsTransaction *tx,uint64_t owner,uint8_t *level,
                            uint32_t *blocks_out)
{
    BtrfsReader *r=tx->r;uint8_t *flat=tx->leaf[TX_FILE];
    uint32_t count=le32(flat+96),pages=1,used=101;
    for(uint32_t i=0;i<count;++i) {
        uint32_t bytes=le32(flat+101+25*i+21);
        if(bytes>r->node-126)return IFS_FS_NO_SPACE;
        if(bytes+25>r->node-used){++pages;used=101;}
        used+=bytes+25;
    }
    if(pages>(r->node-101)/33)return IFS_FS_NO_SPACE;
    uint32_t blocks=pages+(pages>1?1u:0u);
    if(blocks>UINT32_MAX/r->node)return IFS_FS_NO_SPACE;
    uint32_t total=blocks*r->node;
    uint8_t *tree=allocate(r,total);
    if(!tree)return IFS_FS_NO_MEMORY;
    memset(tree,0,total);
    uint8_t *leaves=tree+(pages>1?r->node:0u);
    uint64_t children_at=tx->data_fresh+(pages>1?r->node:0u);
    for(uint32_t i=0;i<pages;++i) {
        uint8_t *leaf=leaves+(size_t)i*r->node;
        memcpy(leaf,flat,96);infiltratr_store_le32(leaf+96,0);leaf[100]=0;
        infiltratr_store_le64(leaf+48,children_at+(uint64_t)i*r->node);
        infiltratr_store_le64(leaf+80,tx->generation);
        infiltratr_store_le64(leaf+88,owner);
    }
    uint32_t page=0;used=101;
    for(uint32_t i=0;i<count;++i) {
        uint8_t *slot=flat+101+25*i,*dest;Key k=disk_key(slot);
        uint32_t bytes=le32(slot+21);
        if(bytes+25>r->node-used){++page;used=101;}
        int rc=btrfs_leaf_insert(leaves+(size_t)page*r->node,r->node,
            k.id,k.type,k.offset,bytes,&dest);
        if(rc!=IFS_FS_OK){release(r,tree);return rc;}
        memcpy(dest,flat+101+le32(slot+17),bytes);used+=bytes+25;
    }
    uint8_t *root=leaves;
    if(pages>1) {
        root=tree;memcpy(root,flat,96);infiltratr_store_le32(root+96,pages);root[100]=1;
        infiltratr_store_le64(root+48,tx->data_fresh);
        infiltratr_store_le64(root+80,tx->generation);infiltratr_store_le64(root+88,owner);
        for(uint32_t i=0;i<pages;++i) {
            uint8_t *leaf=leaves+(size_t)i*r->node,*slot=root+101+33*i;
            memcpy(slot,leaf+101,17);infiltratr_store_le64(slot+17,le64(leaf+48));
            infiltratr_store_le64(slot+25,tx->generation);
        }
    }
    int rc=IFS_FS_OK;
    for(uint32_t i=0;i<pages && rc==IFS_FS_OK;++i) {
        uint8_t *leaf=leaves+(size_t)i*r->node;
        btrfs_block_digest(r->checksum_type,leaf,r->node);
        rc=tx_add_metadata_item(tx,le64(leaf+48),0,owner,leaf);
        if(rc==IFS_FS_OK)rc=tx_group_delta(tx,tx->chunk,r->node,true);
    }
    if(rc==IFS_FS_OK && pages>1) {
        btrfs_block_digest(r->checksum_type,root,r->node);
        rc=tx_add_metadata_item(tx,tx->data_fresh,1,owner,root);
        if(rc==IFS_FS_OK)rc=tx_group_delta(tx,tx->chunk,r->node,true);
    }
    if(rc!=IFS_FS_OK){release(r,tree);return rc;}
    tx->data=tree;tx->data_bytes=total;*level=(uint8_t)(pages>1);*blocks_out=blocks;
    return IFS_FS_OK;
}

static int tx_pack_files(BtrfsTransaction *tx)
{
    BtrfsReader *r=tx->r;
    if(tx->file_capacity==r->node)return IFS_FS_OK;
    uint8_t *flat=tx->leaf[TX_FILE];
    uint32_t count=le32(flat+96),pages=1,used=101;
    for(uint32_t i=0;i<count;++i) {
        uint32_t bytes=le32(flat+101+25*i+21);
        if(bytes>r->node-126)return IFS_FS_NO_SPACE;
        if(bytes+25>r->node-used){++pages;used=101;}
        used+=bytes+25;
    }
    if(pages>(r->node-101)/33)return IFS_FS_NO_SPACE;
    size_t total=(size_t)pages*r->node;
    if(pages>1) {
        int rc=tx_child_space(tx,total);
        if(rc!=IFS_FS_OK)return rc;
    }
    uint8_t *blocks=allocate(r,total);
    if(!blocks)return IFS_FS_NO_MEMORY;
    memset(blocks,0,total);
    for(unsigned i=0;i<pages;++i) {
        uint8_t *b=blocks+(size_t)i*r->node;
        memcpy(b,flat,96);
        infiltratr_store_le64(b+80,tx->generation);
        infiltratr_store_le64(b+88,tx->old[TX_FILE].owner);
        if(pages>1)infiltratr_store_le64(b+48,tx->children_at+(uint64_t)i*r->node);
    }
    uint32_t page=0;used=101;
    for(uint32_t i=0;i<count;++i) {
        uint8_t *slot=flat+101+25*i,*dest;
        Key k=disk_key(slot);
        uint32_t bytes=le32(slot+21);
        if(bytes+25>r->node-used){++page;used=101;}
        int rc=btrfs_leaf_insert(blocks+(size_t)page*r->node,r->node,k.id,k.type,k.offset,bytes,&dest);
        if(rc!=IFS_FS_OK){release(r,blocks);return rc;}
        memcpy(dest,flat+101+le32(slot+17),bytes);
        used+=bytes+25;
    }
    if(pages==1)tx->leaf[TX_FILE]=blocks;
    else {
        uint8_t *parent=allocate(r,r->node);
        if(!parent){release(r,blocks);return IFS_FS_NO_MEMORY;}
        memset(parent,0,r->node);
        memcpy(parent,flat,96);parent[100]=1;infiltratr_store_le32(parent+96,pages);
        infiltratr_store_le64(parent+88,tx->old[TX_FILE].owner);
        for(unsigned i=0;i<pages;++i) {
            uint8_t *b=blocks+(size_t)i*r->node,*slot=parent+101+33*i;
            memcpy(slot,b+101,17);infiltratr_store_le64(slot+17,le64(b+48));
            infiltratr_store_le64(slot+25,tx->generation);
            btrfs_block_digest(r->checksum_type,b,r->node);
        }
        tx->leaf[TX_FILE]=parent;tx->children=blocks;tx->child_count=pages;
    }
    release(r,flat);
    tx->file_capacity=r->node;
    return tx_child_refs(tx);
}
