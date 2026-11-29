/* SPDX-License-Identifier: GPL-3.0-or-later
 * Exercise production Common V2 probe against native formatted media.
 * Probe validates complete tree identity, not just a superblock signature.
 */
#include <infiltratr/filesystem_module_v2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void);
static uint8_t disk[128u*1024u*1024u];
static const size_t primary=65536u, secondary=64u*1024u*1024u;
static int reader(void *ctx,uint64_t at,void *out,uint32_t n)
{
    (void)ctx;
    if(n!=512u || at>sizeof(disk) || n>sizeof(disk)-at)return -1;
    memcpy(out,disk+(size_t)at,n);return 0;
}
static int writer(void *ctx,uint64_t at,const void *in,uint32_t n)
{
    (void)ctx;
    if(n!=512u || at>sizeof(disk) || n>sizeof(disk)-at)return -1;
    memcpy(disk+(size_t)at,in,n);return 0;
}
static int flush(void *ctx){(void)ctx;return 0;}
static void *alloc(void *c,size_t n){(void)c;return malloc(n);}
static void release(void *c,void *p){(void)c;free(p);}
static int entropy(void *ctx,void *p,uint32_t n)
{
    (void)ctx;uint8_t *out=p;
    for(uint32_t i=0;i<n;++i)out[i]=(uint8_t)(i+1u);
    return 0;
}
static void le32(uint8_t *p,uint32_t v){for(int i=0;i<4;++i)p[i]=(uint8_t)(v>>(i*8));}
static void le64(uint8_t *p,uint64_t v){for(int i=0;i<8;++i)p[i]=(uint8_t)(v>>(i*8));}
static uint64_t read64(const uint8_t *p)
{
    uint64_t v=0;
    for(unsigned i=0;i<8;++i)v|=(uint64_t)p[i]<<(8u*i);
    return v;
}
static uint32_t crc32c(const uint8_t *p,size_t n)
{
    uint32_t crc=UINT32_MAX;
    for(size_t i=0;i<n;++i) {
        crc^=p[i];
        for(int bit=0;bit<8;++bit)
            crc=(crc>>1)^(UINT32_C(0x82f63b78)&(uint32_t)(0u-(crc&1u)));
    }
    return ~crc;
}
static void seal(uint8_t *s){le32(s,crc32c(s+32u,4096u-32u));}
static void set64(unsigned at,uint64_t v)
{
    le64(disk+primary+at,v);seal(disk+primary);
    le64(disk+secondary+at,v);seal(disk+secondary);
}
static void set32(unsigned at,uint32_t v)
{
    le32(disk+primary+at,v);seal(disk+primary);
    le32(disk+secondary+at,v);seal(disk+secondary);
}
static void set8(unsigned at,uint8_t v)
{
    disk[primary+at]=v;seal(disk+primary);
    disk[secondary+at]=v;seal(disk+secondary);
}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"Btrfs V2 line %d: %s\n",__LINE__,#x);return 1;}}while(0)
int main(void)
{
    const IfsFsModuleApiV2 *api=infiltrator_filesystem_api_v2();
    CHECK(ifs_fs_api_v2_valid(api,"btrfs"));
    const IfsFsCoreOpsV2 *core=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_CORE);
    const IfsFsVolumeOpsV2 *vol=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_VOLUME);
    CHECK(core && core->probe && core->mount && core->unmount && core->write);
    CHECK(vol && vol->query && vol->format && vol->label && vol->set_label);
    CHECK(core->header.capabilities==IFS_FS_CORE_ALL);
    CHECK(vol->header.capabilities==IFS_FS_VOLUME_ALL);
    IfsFsHostRuntimeV2 h={.abi_version=IFS_FS_HOST_ABI_V2,.structure_bytes=sizeof(h),
        .capabilities=IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE,.volume_bytes=sizeof(disk),
        .logical_sector_bytes=512,.physical_sector_bytes=512,.maximum_transfer_bytes=512,
        .context=disk,.read_at=reader,.write_at=writer,.flush=flush,.allocate=alloc,
        .release=release,.random_bytes=entropy};
    IfsFsHostRuntimeV2 ro=h;ro.capabilities=IFS_FS_HOST_READ_ONLY;ro.write_at=NULL;ro.flush=NULL;
    uint32_t variant=0;
    CHECK(core->probe(&ro,&variant)==IFS_FS_NOT_FOUND);
    CHECK(vol->format(&h,1u,"Probe",0u)==IFS_FS_OK);
    CHECK(core->probe(&ro,&variant)==IFS_FS_OK && variant==1u);
    IfsFsVolumeInfoV2 info={.structure_bytes=sizeof(info)};
    void *mounted=NULL;
    CHECK(core->mount(&ro,&mounted,&info)==IFS_FS_OK && mounted);
    CHECK(core->unmount(mounted)==IFS_FS_OK);
    /* A bad primary checksum is recoverable only from a verified mirror. */
    disk[primary]^=1u;
    CHECK(core->probe(&ro,&variant)==IFS_FS_OK && variant==1u);
    disk[secondary]^=1u;variant=123u;
    CHECK(core->probe(&ro,&variant)==IFS_FS_CORRUPT && !variant);
    disk[primary]^=1u;disk[secondary]^=1u;
    uint64_t used=read64(disk+primary+120u),root=read64(disk+primary+80u),
             chunk=read64(disk+primary+88u),generation=read64(disk+primary+72u),
             incompat=read64(disk+primary+188u),compat_ro=read64(disk+primary+180u);
    set64(120u,sizeof(disk)+1u);
    CHECK(core->probe(&ro,&variant)==IFS_FS_CORRUPT && !variant);
    set64(120u,used);
    set64(72u,0u);
    CHECK(core->probe(&ro,&variant)==IFS_FS_CORRUPT && !variant);
    set64(72u,generation);
    set64(80u,root+1u);
    CHECK(core->probe(&ro,&variant)==IFS_FS_CORRUPT && !variant);
    set64(80u,root);
    set64(88u,chunk+1u);
    CHECK(core->probe(&ro,&variant)==IFS_FS_CORRUPT && !variant);
    set64(88u,chunk);
    set32(144u,131072u);set32(148u,131072u);
    CHECK(core->probe(&ro,&variant)==IFS_FS_CORRUPT && !variant);
    set32(144u,4096u);set32(148u,4096u);
    for(unsigned field=198u;field<=200u;++field) {
        set8(field,8u);
        CHECK(core->probe(&ro,&variant)==IFS_FS_CORRUPT && !variant);
        set8(field,0u);
    }
    set64(188u,incompat|(UINT64_C(1)<<12u));
    CHECK(core->probe(&ro,&variant)==IFS_FS_UNSUPPORTED && !variant);
    set64(188u,incompat|(UINT64_C(1)<<61u));
    CHECK(core->probe(&ro,&variant)==IFS_FS_UNSUPPORTED && !variant);
    set64(188u,incompat);
    set64(180u,compat_ro|(UINT64_C(1)<<60u));
    CHECK(core->probe(&ro,&variant)==IFS_FS_UNSUPPORTED && !variant);
    set64(180u,compat_ro);
    /* Matching checksum but forged filesystem identity must not mount. */
    uint8_t fsid[16];memcpy(fsid,disk+primary+32u,sizeof(fsid));
    memset(disk+primary+32u,0,sizeof(fsid));seal(disk+primary);
    memset(disk+secondary+32u,0,sizeof(fsid));seal(disk+secondary);
    CHECK(core->probe(&ro,&variant)==IFS_FS_CORRUPT && !variant);
    memcpy(disk+primary+32u,fsid,sizeof(fsid));seal(disk+primary);
    memcpy(disk+secondary+32u,fsid,sizeof(fsid));seal(disk+secondary);
    CHECK(core->probe(&ro,&variant)==IFS_FS_OK && variant==1u);
    ro.maximum_transfer_bytes=0;
    CHECK(core->probe(&ro,&variant)==IFS_FS_INVALID);
    return 0;
}
