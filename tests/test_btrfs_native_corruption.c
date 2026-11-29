/* SPDX-License-Identifier: GPL-3.0-or-later
 * Fail-closed damaged-media regression against the actual Common V2
 * provider. No legacy analyser, worker protocol or stage-file bridge.
 */
#include <infiltratr/filesystem_module_v2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void);
static uint8_t image[256u*1024u],original[sizeof(image)];
static unsigned writes,flushes;
static int read_at(void *context,uint64_t at,void *out,uint32_t n)
{
    (void)context;
    if(at%512u || n!=512u || at>sizeof(image) || n>sizeof(image)-at)return -1;
    memcpy(out,image+(size_t)at,n);
    return 0;
}
static int write_at(void *context,uint64_t at,const void *data,uint32_t n)
{
    (void)context;
    if(at%512u || n!=512u || at>sizeof(image) || n>sizeof(image)-at)return -1;
    ++writes;memcpy(image+(size_t)at,data,n);
    return 0;
}
static int flush(void *context){(void)context;++flushes;return 0;}
static void *alloc(void *context,size_t n){(void)context;return malloc(n);}
static void release(void *context,void *p){(void)context;free(p);}
#define CHECK(expr) do { if(!(expr)) { \
    fprintf(stderr,"Btrfs Common V2 corruption line %d: %s\n",__LINE__,#expr); \
    return 1; } } while(0)
int main(void)
{
    const IfsFsModuleApiV2 *api=infiltrator_filesystem_api_v2();
    CHECK(ifs_fs_api_v2_valid(api,"btrfs"));
    const IfsFsCoreOpsV2 *core=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_CORE);
    const IfsFsVolumeOpsV2 *vol=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_VOLUME);
    const IfsFsDefragOpsV2 *defrag=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_DEFRAG);
    CHECK(core && core->probe && core->mount && core->write && vol && vol->repair &&
          defrag && defrag->plan && defrag->execute && defrag->verify);
    IfsFsHostRuntimeV2 host={.abi_version=IFS_FS_HOST_ABI_V2,.structure_bytes=sizeof(host),
        .capabilities=IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE,.volume_bytes=sizeof(image),
        .logical_sector_bytes=512,.physical_sector_bytes=512,.maximum_transfer_bytes=512,
        .context=image,.read_at=read_at,.write_at=write_at,.flush=flush,
        .allocate=alloc,.release=release};
    uint32_t variant=123;
    CHECK(core->probe(&host,&variant)==IFS_FS_NOT_FOUND && !variant);
    /* Matching magic without an authenticated superblock is insufficient
     * even on an exclusive writable host. No write callback may be invoked. */
    memcpy(image+65536u+64u,"_BHRfS_M",8);
    memcpy(original,image,sizeof(image));
    CHECK(core->probe(&host,&variant)==IFS_FS_CORRUPT && !variant);
    IfsFsVolumeInfoV2 info={.structure_bytes=sizeof(info)};
    void *mount=NULL;
    CHECK(core->mount(&host,&mount,&info)==IFS_FS_CORRUPT && !mount);
    void *plan=NULL;
    uint64_t moved=0,repairs=0;
    CHECK(defrag->plan(mount,"/",0,&plan)!=IFS_FS_OK && !plan);
    CHECK(defrag->execute(mount,plan,&moved)!=IFS_FS_OK && !moved);
    CHECK(defrag->verify(mount,plan)!=IFS_FS_OK);
    CHECK(vol->repair(mount,0,&repairs)!=IFS_FS_OK && !repairs);
    CHECK(core->write(mount,"/bad",0,"X",1)!=IFS_FS_OK);
    CHECK(!writes && !flushes && !memcmp(image,original,sizeof(image)));
    return 0;
}
