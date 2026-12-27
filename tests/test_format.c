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
static uint64_t monotonic_ns(void *ctx)
{
    (void)ctx;struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now))return 0;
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
        .capabilities=IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE|IFS_FS_HOST_CLOCK,
        .volume_bytes=m.bytes,.logical_sector_bytes=m.sector,
        .physical_sector_bytes=m.sector,.maximum_transfer_bytes=m.sector,
        .context=&m,.read_at=rd,.write_at=wr,.flush=flush,
        .allocate=allocate,.release=release,.random_bytes=entropy,.realtime_ns=now_ns,.monotonic_ns=monotonic_ns
    },ro=h;
    ro.capabilities=IFS_FS_HOST_READ_ONLY|IFS_FS_HOST_CLOCK;ro.write_at=NULL;ro.flush=NULL;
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
          /* Prefix + system chunk + eight mixed-group tree nodes
           * + the secondary superblock reservation. */
          info.free_bytes==m.bytes-5u*1024u*1024u-8u*4096u-65536u);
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
    uint8_t payload[12288],got[12288];
    for(size_t i=0;i<sizeof(payload);++i)payload[i]=(uint8_t)(i*31u+i/251u);
    CHECK(core->write(mount,"/payload",0,payload,sizeof(payload))==IFS_FS_OK);
    CHECK(core->read(mount,"/payload",0,got,sizeof(got))==IFS_FS_OK &&
          !memcmp(payload,got,sizeof(got)));
    const IfsFsDefragOpsV2 *defrag=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_DEFRAG);
    CHECK(defrag && defrag->map);
    IfsFsExtentV2 original[4],edited[4];uint32_t runs=0;
    CHECK(defrag->map(mount,"/payload",0,original,4,&runs)==IFS_FS_OK && runs==1);
    /* A tiny unaligned write inside the middle sector must preserve the
     * physical addresses of both adjacent slices of the old extent. */
    const uint8_t patch[]={0xab,0xcd,0xef,0x12,0x34};
    CHECK(core->write(mount,"/payload",4103,patch,sizeof(patch))==IFS_FS_OK);
    memcpy(payload+4103,patch,sizeof(patch));
    CHECK(core->read(mount,"/payload",0,got,sizeof(got))==IFS_FS_OK &&
          !memcmp(payload,got,sizeof(got)));
    CHECK(defrag->map(mount,"/payload",0,edited,4,&runs)==IFS_FS_OK && runs==3);
    CHECK(edited[0].physical_offset==original[0].physical_offset &&
          edited[0].length==4096 && edited[1].length==4096 &&
          edited[2].physical_offset==original[0].physical_offset+8192 &&
          edited[2].length==4096);
    /* A large gap must remain sparse instead of being materialised. */
    CHECK(core->create(mount,"/sparse",IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    CHECK(vol->query(mount,&info)==IFS_FS_OK);
    uint64_t free_before=info.free_bytes;
    CHECK(core->write(mount,"/sparse",1048579,patch,sizeof(patch))==IFS_FS_OK);
    CHECK(vol->query(mount,&info)==IFS_FS_OK && info.free_bytes<=free_before &&
          free_before-info.free_bytes<65536);
    CHECK(core->stat(mount,"/sparse",&entry)==IFS_FS_OK && entry.size_bytes==1048584);
    CHECK(core->read(mount,"/sparse",524288,got,4096)==IFS_FS_OK);
    for(unsigned i=0;i<4096;++i)CHECK(got[i]==0);
    CHECK(core->read(mount,"/sparse",1048576,got,8)==IFS_FS_OK &&
          !got[0] && !got[1] && !got[2] && !memcmp(got+3,patch,sizeof(patch)));
    /* Force a level-one filesystem tree using enough directory and inode
     * records to exceed the formatter's 4 KiB leaf. */
    char path[64];
    for(unsigned i=0;i<24;++i) {
        CHECK(snprintf(path,sizeof(path),"/file-%02u",i)>0);
        CHECK(core->create(mount,path,IFS_FS_ENTRY_FILE)==IFS_FS_OK);
    }
    CHECK(core->stat(mount,"/file-23",&entry)==IFS_FS_OK);
    void *plan=NULL;
    CHECK(defrag && defrag->plan && defrag->execute && defrag->verify && defrag->release_plan);
    before=m.writes;
    CHECK(defrag->plan(mount,"/payload",0,&plan)==IFS_FS_OK && plan && m.writes==before);
    uint64_t moved=UINT64_MAX;
    CHECK(defrag->execute(mount,plan,&moved)==IFS_FS_OK && moved==sizeof(payload));
    CHECK(defrag->verify(mount,plan)==IFS_FS_OK);
    defrag->release_plan(mount,plan);
    CHECK(defrag->map(mount,"/payload",0,edited,4,&runs)==IFS_FS_OK && runs==1);
    CHECK(core->read(mount,"/payload",0,got,sizeof(got))==IFS_FS_OK &&
          !memcmp(payload,got,sizeof(got)));
    CHECK(core->rename(mount,"/payload","/renamed")==IFS_FS_OK);
    CHECK(core->truncate(mount,"/renamed",4096)==IFS_FS_OK);
    IfsFsExtentV2 prefix[2];
    CHECK(defrag->map(mount,"/renamed",0,prefix,2,&runs)==IFS_FS_OK && runs==1 &&
          prefix[0].physical_offset==edited[0].physical_offset && prefix[0].length==4096);
    CHECK(vol->query(mount,&info)==IFS_FS_OK);
    free_before=info.free_bytes;
    CHECK(core->truncate(mount,"/sparse",8u*1024u*1024u)==IFS_FS_OK);
    CHECK(vol->query(mount,&info)==IFS_FS_OK && info.free_bytes<=free_before &&
          free_before-info.free_bytes<65536);
    CHECK(core->read(mount,"/sparse",7u*1024u*1024u,got,4096)==IFS_FS_OK);
    for(unsigned i=0;i<4096;++i)CHECK(got[i]==0);
    CHECK(core->truncate(mount,"/sparse",1048581)==IFS_FS_OK);
    CHECK(core->truncate(mount,"/sparse",1048584)==IFS_FS_OK);
    CHECK(core->read(mount,"/sparse",1048576,got,8)==IFS_FS_OK &&
          !got[0] && !got[1] && !got[2] && !memcmp(got+3,patch,2) &&
          !got[5] && !got[6] && !got[7]);
    for(unsigned i=0;i<24;++i) {
        CHECK(snprintf(path,sizeof(path),"/file-%02u",i)>0);
        CHECK(core->remove(mount,path)==IFS_FS_OK);
    }
    /* Canonical codec framing must survive independent btrfs check and
     * the native reader; verify actual physical allocation savings. */
    const IfsFsMetadataOpsV2 *meta=(const void*)ifs_fs_group_v2(api,IFS_FS_GROUP_METADATA);
    CHECK(meta && meta->set_xattr && meta->get_xattr);
    CHECK(core->create(mount,"/compressed",IFS_FS_ENTRY_DIRECTORY)==IFS_FS_OK);
    static uint8_t compressible[65536],decoded[65536];
    memset(compressible,'Q',sizeof(compressible));
    const char *codecs[]={"zlib","lzo","zstd"};
    for(unsigned i=0;i<3;++i) {
        CHECK(meta->set_xattr(mount,"/compressed","btrfs.compression",
                              codecs[i],(uint32_t)strlen(codecs[i]),0)==IFS_FS_OK);
        CHECK(snprintf(path,sizeof(path),"/compressed/%s",codecs[i])>0);
        CHECK(core->create(mount,path,IFS_FS_ENTRY_FILE)==IFS_FS_OK);
        char property[4];uint32_t property_bytes=0;
        CHECK(meta->get_xattr(mount,path,"btrfs.compression",property,sizeof(property),
                              &property_bytes)==IFS_FS_OK &&
              property_bytes==strlen(codecs[i]) && !memcmp(property,codecs[i],property_bytes));
        CHECK(vol->query(mount,&info)==IFS_FS_OK);free_before=info.free_bytes;
        CHECK(core->write(mount,path,0,compressible,sizeof(compressible))==IFS_FS_OK);
        CHECK(vol->query(mount,&info)==IFS_FS_OK && info.free_bytes<=free_before &&
              free_before-info.free_bytes<32768);
        CHECK(core->read(mount,path,0,decoded,sizeof(decoded))==IFS_FS_OK &&
              !memcmp(compressible,decoded,sizeof(decoded)));
        CHECK(core->write(mount,path,8197,patch,sizeof(patch))==IFS_FS_OK);
        CHECK(core->read(mount,path,0,decoded,sizeof(decoded))==IFS_FS_OK);
        CHECK(!memcmp(decoded,compressible,8197) &&
              !memcmp(decoded+8197,patch,sizeof(patch)) &&
              !memcmp(decoded+8197+sizeof(patch),compressible+8197+sizeof(patch),
                      sizeof(decoded)-8197-sizeof(patch)));
    }
    CHECK(core->unmount(mount)==IFS_FS_OK);
    CHECK(core->mount(&ro,&mount,&info)==IFS_FS_OK && mount);
    CHECK(vol->label(mount,label,sizeof(label),&label_bytes)==IFS_FS_OK &&
          !strcmp(label,"WritableBTRFS"));
    CHECK(core->write(mount,"/renamed",0,payload,1)==IFS_FS_ACCESS);
    CHECK(core->stat(mount,"/renamed",&entry)==IFS_FS_OK && entry.size_bytes==4096);
    CHECK(core->read(mount,"/renamed",0,got,4096)==IFS_FS_OK && !memcmp(payload,got,4096));
    CHECK(core->stat(mount,"/sparse",&entry)==IFS_FS_OK && entry.size_bytes==1048584);
    CHECK(core->read(mount,"/sparse",1048576,got,8)==IFS_FS_OK &&
          !got[0] && !got[1] && !got[2] && !memcmp(got+3,patch,2) &&
          !got[5] && !got[6] && !got[7]);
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
