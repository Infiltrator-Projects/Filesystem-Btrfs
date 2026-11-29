/* SPDX-License-Identifier: GPL-3.0-or-later
 * Edit a freshly initialized or structurally verified Btrfs leaf in memory.
 * Slots ascend by key while their payloads grow down from the block end.
 */
#ifndef BTRFS_LEAF_H
#define BTRFS_LEAF_H
#include <infiltratr/endian.h>
#include <string.h>

static inline int btrfs_slot_order(const uint8_t *slot, uint64_t object, uint8_t type,
                                   uint64_t offset)
{
    uint64_t id=infiltratr_load_le64(slot), off=infiltratr_load_le64(slot+9);
    if(id!=object) return id<object ? -1 : 1;
    if(slot[8]!=type) return slot[8]<type ? -1 : 1;
    return off<offset ? -1 : off>offset;
}
static inline uint32_t btrfs_slot_index(const uint8_t *block, uint64_t object, uint8_t type,
                                        uint64_t offset)
{
    uint32_t lo=0, hi=infiltratr_load_le32(block+96);
    while(lo<hi) {
        uint32_t mid=lo+(hi-lo)/2;
        if(btrfs_slot_order(block+101+25*mid,object,type,offset)<0) lo=mid+1;
        else hi=mid;
    }
    return lo;
}
static inline int btrfs_leaf_insert(uint8_t *block,uint32_t node,uint64_t object,uint8_t type,
                                    uint64_t offset,uint32_t bytes,uint8_t **payload)
{
    uint32_t count=infiltratr_load_le32(block+96);
    if(node<101 || count>(node-101)/25 || block[100]) return IFS_FS_CORRUPT;
    uint8_t *slots=block+101;
    uint32_t index=btrfs_slot_index(block,object,type,offset);
    uint8_t *slot=slots+25*index;
    if(index<count && !btrfs_slot_order(slot,object,type,offset)) return IFS_FS_EXISTS;
    uint32_t bottom=count?infiltratr_load_le32(slots+25*(count-1)+17):node-101;
    uint32_t top=index?infiltratr_load_le32(slot-25+17):node-101;
    if(top>node-101 || bottom>top || bottom<25*count) return IFS_FS_CORRUPT;
    if(bytes>bottom || bottom-bytes<25*(count+1)) return IFS_FS_NO_SPACE;
    memmove(slots+bottom-bytes,slots+bottom,top-bottom);
    memmove(slot+25,slot,25*(count-index));
    for(uint32_t i=index+1;i<=count;++i) {
        uint8_t *position=slots+25*i+17;
        infiltratr_store_le32(position,infiltratr_load_le32(position)-bytes);
    }
    infiltratr_store_le64(slot,object); slot[8]=type;
    infiltratr_store_le64(slot+9,offset);
    infiltratr_store_le32(slot+17,top-bytes); infiltratr_store_le32(slot+21,bytes);
    infiltratr_store_le32(block+96,count+1);
    *payload=slots+top-bytes;
    memset(*payload,0,bytes);
    return IFS_FS_OK;
}
static inline void btrfs_leaf_remove(uint8_t *block,uint32_t index)
{
    uint32_t count=infiltratr_load_le32(block+96);
    uint8_t *slots=block+101,*slot=slots+25*index;
    uint32_t bottom=infiltratr_load_le32(slots+25*(count-1)+17);
    uint32_t off=infiltratr_load_le32(slot+17), bytes=infiltratr_load_le32(slot+21);
    memmove(slots+bottom+bytes,slots+bottom,off-bottom);
    memmove(slot,slot+25,25*(count-index-1));
    for(uint32_t i=index;i<count-1;++i) {
        uint8_t *pos=slots+25*i+17;
        infiltratr_store_le32(pos,infiltratr_load_le32(pos)+bytes);
    }
    memset(slots+25*(count-1),0,25);
    infiltratr_store_le32(block+96,count-1);
}
#endif
