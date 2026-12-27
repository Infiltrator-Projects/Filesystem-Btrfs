/* SPDX-License-Identifier: GPL-3.0-or-later
 * Hosted-only Btrfs compression encoders. The libraries implement codecs,
 * never filesystem operations. All format framing, extent allocation,
 * checksums and publication remain owned by this native provider.
 */
#ifndef IFS_BTRFS_ENCODE_H
#define IFS_BTRFS_ENCODE_H
#include <zlib.h>
#include <lzo/lzo1x.h>
#include <zstd.h>
#include <zstd_errors.h>

static int btrfs_encode_lzo(BtrfsReader *r,const uint8_t *plain,uint32_t bytes,
                            uint8_t *out,uint32_t *used)
{
    if(lzo_init()!=LZO_E_OK)return IFS_FS_IO_ERROR;
    size_t cap=r->sector+r->sector/16u+67u;
    uint8_t *scratch=allocate(r,cap);
    void *work=allocate(r,LZO1X_1_MEM_COMPRESS);
    if(!scratch || !work){release(r,scratch);release(r,work);return IFS_FS_NO_MEMORY;}
    uint32_t pos=4;
    int rc=IFS_FS_OK;
    for(uint32_t at=0;at<bytes;at+=r->sector) {
        lzo_uint n=(lzo_uint)cap;
        if(lzo1x_1_compress(plain+at,r->sector,scratch,&n,work)!=LZO_E_OK || n>cap) {
            rc=IFS_FS_IO_ERROR;break;
        }
        if(pos>bytes || bytes-pos<4 || n>bytes-pos-4){pos=0;break;}
        infiltratr_store_le32(out+pos,(uint32_t)n);pos+=4;
        memcpy(out+pos,scratch,n);pos+=(uint32_t)n;
        uint32_t left=r->sector-pos%r->sector;
        if(left<4) {
            if(left>bytes-pos){pos=0;break;}
            memset(out+pos,0,left);pos+=left;
        }
    }
    if(rc==IFS_FS_OK && pos)infiltratr_store_le32(out,pos);
    *used=pos;
    release(r,scratch);release(r,work);
    return rc;
}

/* Zero return length means the encoded representation would occupy at
 * least as many sectors as the original. Store the original in that case. */
static int btrfs_encode_extent(BtrfsReader *r,unsigned codec,const uint8_t *plain,
                               uint32_t bytes,uint8_t *out,uint32_t *stored)
{
    *stored=0;
    if(!bytes || bytes>128u*1024u || bytes%r->sector || !codec || codec>3)
        return IFS_FS_INVALID;
    uint32_t n=0;
    int rc=IFS_FS_OK;
    if(codec==1) {
        uLongf length=bytes;
        int status=compress2(out,&length,plain,bytes,Z_DEFAULT_COMPRESSION);
        if(status==Z_OK)n=(uint32_t)length;
        else if(status==Z_MEM_ERROR)return IFS_FS_NO_MEMORY;
        else if(status!=Z_BUF_ERROR)return IFS_FS_IO_ERROR;
    } else if(codec==2) {
        rc=btrfs_encode_lzo(r,plain,bytes,out,&n);
    } else {
        size_t length=ZSTD_compress(out,bytes,plain,bytes,3);
        if(!ZSTD_isError(length))n=(uint32_t)length;
        else if(ZSTD_getErrorCode(length)==ZSTD_error_memory_allocation)return IFS_FS_NO_MEMORY;
        else if(ZSTD_getErrorCode(length)!=ZSTD_error_dstSize_tooSmall)return IFS_FS_IO_ERROR;
    }
    if(rc!=IFS_FS_OK || !n)return rc;
    uint32_t rounded=(n+r->sector-1u)&~(r->sector-1u);
    if(rounded>=bytes)return IFS_FS_OK;
    memset(out+n,0,rounded-n);
    *stored=rounded;
    return IFS_FS_OK;
}
#endif
