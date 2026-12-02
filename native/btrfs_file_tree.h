/* SPDX-License-Identifier: GPL-3.0-or-later
 * Repack edited file-tree items into Btrfs leaves and, when necessary,
 * publish their lowest keys and exact generations in a level-one root.
 */
static int tx_child_space(BtrfsTransaction *tx,uint64_t bytes)
{
    uint64_t reserved=tx->fresh+tx->trees*(uint64_t)tx->r->node+
        (tx->data_chunk==tx->chunk?tx->data_bytes:0u);
    uint64_t base=tx->chunk->physical[0],logical=tx->chunk->logical;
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
    uint8_t *extents=tx->leaf[TX_EXTENT];
    for(unsigned i=0;i<tx->old_count;++i) {
        uint8_t *slot=tx->old_index+101+33*i;
        Key key={le64(slot+17),169,0};
        uint32_t size;
        uint8_t *ref=tx_find(extents,key,&size);
        if(!ref || size!=33 || le64(ref)!=1 || le64(ref+8)!=le64(slot+25) ||
           le64(ref+16)!=2 || ref[24]!=176 ||
           le64(ref+25)!=tx->old[TX_FILE].owner)return IFS_FS_UNSUPPORTED;
        btrfs_leaf_remove(extents,btrfs_slot_index(extents,key.id,key.type,key.offset));
    }
    for(unsigned i=0;i<tx->child_count;++i) {
        uint64_t at=tx->children_at+i*(uint64_t)tx->r->node;
        uint8_t *ref;
        int rc=tx_insert(tx,TX_EXTENT,(Key){at,169,0},33,&ref);
        if(rc!=IFS_FS_OK)return rc;
        infiltratr_store_le64(ref,1);infiltratr_store_le64(ref+8,tx->generation);
        infiltratr_store_le64(ref+16,2);ref[24]=176;
        infiltratr_store_le64(ref+25,tx->old[TX_FILE].owner);
    }
    uint32_t size;
    uint8_t *group=tx_find(tx_group_items(tx),
        (Key){tx->chunk->logical,192,tx->chunk->length},&size);
    uint64_t old=tx->old_count*(uint64_t)tx->r->node,fresh=tx->child_count*(uint64_t)tx->r->node;
    if(!group || size!=24 || le64(group)<old || tx->used<old)return IFS_FS_CORRUPT;
    uint64_t used=le64(group)-old;
    if(used>tx->chunk->length || fresh>tx->chunk->length-used ||
       fresh>tx->r->total-(tx->used-old))return IFS_FS_NO_SPACE;
    infiltratr_store_le64(group,used+fresh);
    tx->used=tx->used-old+fresh;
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
