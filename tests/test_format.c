/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <infiltratr/filesystem_module_v2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/random.h>
#include <time.h>
typedef struct {int fd;uint32_t sector;uint64_t bytes;unsigned writes;} Media;
static int rd(void *ctx,uint64_t at,void *p,uint32_t n)
{
    Media *m=ctx;
    if(at%m->sector || n%m->sector || n>m->sector || at>m->bytes || n>m->bytes-at)return -1;
    return pread(m->fd,p,n,(off_t)at)==(ssize_t)n?0:-1;
}
static int wr(void *ctx,uint64_t at,const void *p,uint32_t n)
{
    Media *m=ctx;
    if(at%m->sector || n%m->sector || n>m->sector || at>m->bytes || n>m->bytes-at)return -1;
    ++m->writes;
    return pwrite(m->fd,p,n,(off_t)at)==(ssize_t)n?0:-1;
}
static int flush(void *ctx){return fsync(((Media*)ctx)->fd);}
static void *allocate(void *ctx,size_t n){(void)ctx;return malloc(n);}
static void release(void *ctx,void *p){(void)ctx;free(p);}
static int entropy(void *ctx,void *p,uint32_t n)
{(void)ctx;return getrandom(p,n,0)==(ssize_t)n?0:-1;}
static uint64_t now_ns(void *ctx)
{
    (void)ctx;struct timespec now;
    if(clock_gettime(CLOCK_REALTIME,&now))return 0;
    return (uint64_t)now.tv_sec*UINT64_C(1000000000)+(uint64_t)now.tv_nsec;
}
#define CHECK(x) do {if(!(x)){fprintf(stderr,"BTRFS format line %d: %s\n",__LINE__,#x);goto done;}}while(0)
int main(int argc,char **argv)
{
    if(argc!=5)return 2;
    void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
    if(!lib){fprintf(stderr,"%s\n",dlerror());return 2;}
    IfsFsModuleApiEntryV2 get=NULL;
    void *symbol=dlsym(lib,IFS_FS_COMMON_EXPORT_V2);
    if(!symbol || sizeof(get)!=sizeof(symbol))return 2;
    memcpy(&get,&symbol,sizeof(get));
    const IfsFsModuleApiV2 *api=get();
    if(!ifs_fs_api_v2_valid(api,"btrfs"))return 2;
    const IfsFsCoreOpsV2 *core=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_CORE);
    const IfsFsVolumeOpsV2 *vol=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_VOLUME);
    if(!core || !vol || !vol->format)return 2;
    Media m={.sector=(uint32_t)strtoul(argv[4],NULL,10),.bytes=128ull*1024u*1024u};
    uint32_t variant=(uint32_t)strtoul(argv[3],NULL,10);
    m.fd=open(argv[2],O_CREAT|O_EXCL|O_NOFOLLOW|O_RDWR,0600);
    if(m.fd<0)return 2;
    int result=1;
    CHECK(ftruncate(m.fd,(off_t)m.bytes)==0);
    IfsFsHostRuntimeV2 h={
        .abi_version=IFS_FS_HOST_ABI_V2,.structure_bytes=sizeof(h),
        .capabilities=IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE,
        .volume_bytes=m.bytes,.logical_sector_bytes=m.sector,
        .physical_sector_bytes=m.sector,.maximum_transfer_bytes=m.sector,
        .context=&m,.read_at=rd,.write_at=wr,.flush=flush,
        .allocate=allocate,.release=release,.random_bytes=entropy,.realtime_ns=now_ns
    },ro=h;
    ro.capabilities=IFS_FS_HOST_READ_ONLY;ro.write_at=NULL;ro.flush=NULL;
    CHECK(vol->format(&ro,variant,"NativeBTRFS",0u)==IFS_FS_ACCESS);
    CHECK(vol->format(&h,3u,"NativeBTRFS",0u)==IFS_FS_UNSUPPORTED);
    CHECK(vol->format(&h,variant,"Invalid/Name",0u)==IFS_FS_INVALID);
    CHECK(!m.writes);
    CHECK(vol->format(&h,variant,"NativeBTRFS",0u)==IFS_FS_OK);
    uint32_t detected=0;void *mount=NULL;
    IfsFsVolumeInfoV2 info={.structure_bytes=sizeof(info)};
    char name[128];
    IfsFsEntryV2 entry={.structure_bytes=sizeof(entry),.name=name,.name_capacity=sizeof(name)};
    CHECK(core->probe(&ro,&detected)==IFS_FS_OK && detected==variant);
    CHECK(core->mount(&ro,&mount,&info)==IFS_FS_OK && mount);
    CHECK(info.variant==variant && info.total_bytes==m.bytes &&
          info.free_bytes==m.bytes-9u*4096u);
    char label[257],tiny[2]={'X','X'};
    uint32_t label_bytes=0;
    CHECK(vol->label && vol->set_label &&
          vol->label(mount,label,sizeof(label),&label_bytes)==IFS_FS_OK &&
          label_bytes==11u && !strcmp(label,"NativeBTRFS"));
    CHECK(vol->label(mount,tiny,sizeof(tiny),&label_bytes)==IFS_FS_NO_SPACE &&
          !label_bytes && tiny[0]=='X' && tiny[1]=='X');
    CHECK(core->stat(mount,"/",&entry)==IFS_FS_OK && entry.type==IFS_FS_ENTRY_DIRECTORY);
    CHECK(core->directory_entry(mount,"/",0u,&entry)==IFS_FS_END);
    CHECK(vol->format(&h,variant,"NativeBTRFS",0u)==IFS_FS_BUSY);
    unsigned before=m.writes;
    CHECK(vol->set_label(mount,"Forbidden")==IFS_FS_ACCESS && m.writes==before);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&h,&mount,&info)==IFS_FS_OK && mount);
    CHECK(vol->set_label(mount,"WritableBTRFS")==IFS_FS_OK);
    CHECK(core->create && core->write && core->remove && core->rename && core->truncate);
    CHECK(core->create(mount,"/payload",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    uint8_t payload[8192],got[8192];
    for(size_t i=0;i<sizeof(payload);++i)payload[i]=(uint8_t)(i*31u+i/251u);
    CHECK(core->write(mount,"/payload",0,payload,sizeof(payload))==IFS_FS_OK);
    CHECK(core->read(mount,"/payload",0,got,sizeof(got))==IFS_FS_OK &&
          !memcmp(payload,got,sizeof(got)));
    /* Force a level-one filesystem tree using enough directory and inode
     * records to exceed the formatter's 4 KiB leaf. */
    char path[64];
    for(unsigned i=0;i<24;++i) {
        CHECK(snprintf(path,sizeof(path),"/file-%02u",i)>0);
        CHECK(core->create(mount,path,IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    }
    CHECK(core->stat(mount,"/file-23",&entry)==IFS_FS_OK);
    const IfsFsDefragOpsV2 *defrag=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_DEFRAG);
    void *plan=NULL;
    CHECK(defrag && defrag->plan && defrag->execute && defrag->verify && defrag->release_plan);
    before=m.writes;
    CHECK(defrag->plan(mount,"/payload",0,&plan)==IFS_FS_OK && plan && m.writes==before);
    uint64_t moved=UINT64_MAX;
    CHECK(defrag->execute(mount,plan,&moved)==IFS_FS_OK && moved==0);
    CHECK(defrag->verify(mount,plan)==IFS_FS_OK);
    defrag->release_plan(mount,plan);
    CHECK(core->rename(mount,"/payload","/renamed")==IFS_FS_OK);
    CHECK(core->truncate(mount,"/renamed",4096)==IFS_FS_OK);
    for(unsigned i=0;i<24;++i) {
        CHECK(snprintf(path,sizeof(path),"/file-%02u",i)>0);
        CHECK(core->remove(mount,path)==IFS_FS_OK);
    }
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&ro,&mount,&info)==IFS_FS_OK && mount);
    CHECK(vol->label(mount,label,sizeof(label),&label_bytes)==IFS_FS_OK &&
          !strcmp(label,"WritableBTRFS"));
    CHECK(core->stat(mount,"/renamed",&entry)==IFS_FS_OK && entry.size_bytes==4096);
    CHECK(core->read(mount,"/renamed",0,got,4096)==IFS_FS_OK && !memcmp(payload,got,4096));
    CHECK(core->stat(mount,"/payload",&entry)==IFS_FS_NOT_FOUND);
    CHECK(core->stat(mount,"/file-23",&entry)==IFS_FS_NOT_FOUND);
    CHECK(core->unmount(mount)==IFS_FS_OK);
    puts("BTRFS native format, write, split-tree plan, collapse and remount PASS");
    result=0;
done:
    close(m.fd);dlclose(lib);
    if(result)unlink(argv[2]);
    return result;
}
