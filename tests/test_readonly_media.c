/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include <infiltratr/filesystem_module_v2.h>
#include <stdbool.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "line %d: %s\n", __LINE__, #x);                                        \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
typedef struct {
    int fd;
    uint32_t sector;
    int fail;
} Device;
static const IfsFsCoreOpsV2 *unmount_during_read;
static void *active_volume;
static int observed_unmount;
static int read_at(void *ctx, uint64_t at, void *out, uint32_t n)
{
    if (unmount_during_read) {
        const IfsFsCoreOpsV2 *ops=unmount_during_read;
        unmount_during_read=NULL;
        observed_unmount=ops->unmount(active_volume);
        if (observed_unmount!=IFS_FS_BUSY) return -1;
    }
    Device *d = ctx;
    if (d->fail || at % d->sector || !n || n % d->sector || n > 16384)
        return -1;
    return pread(d->fd, out, n, (off_t)at) == (ssize_t)n ? 0 : -1;
}
static void *alloc(void *ctx, size_t n)
{
    (void)ctx;
    return malloc(n);
}
static void drop(void *ctx, void *p)
{
    (void)ctx;
    free(p);
}
static int check_file(const IfsFsCoreOpsV2 *core, void *mount, const char *source, const char *name)
{
    char local[1024], path[300], result[260];
    CHECK(snprintf(local, sizeof(local), "%s/boot/%s", source, name) < (int)sizeof(local));
    CHECK(snprintf(path, sizeof(path), "/boot/%s", name) < (int)sizeof(path));
    int fd = open(local, O_RDONLY);
    struct stat st;
    CHECK(fd >= 0 && !fstat(fd, &st));
    IfsFsEntryV2 entry = {
        .structure_bytes = sizeof(entry), .name = result, .name_capacity = sizeof(result)};
    CHECK(core->stat(mount, path, &entry) == IFS_FS_OK && entry.type == IFS_FS_ENTRY_FILE);
    CHECK(entry.size_bytes == (uint64_t)st.st_size && !strcmp(result, name) &&
          entry.name_bytes == strlen(name));
    uint8_t got[65533], expected[sizeof(got)];
    uint64_t offset = 0;
    while (offset < entry.size_bytes) {
        uint32_t n = entry.size_bytes - offset > sizeof(got)
                         ? sizeof(got)
                         : (uint32_t)(entry.size_bytes - offset);
        CHECK(pread(fd, expected, n, (off_t)offset) == n);
        int rc = core->read(mount, path, offset, got, n);
        if (rc != IFS_FS_OK)
            fprintf(stderr, "%s offset %llu read %d\n", path, (unsigned long long)offset, rc);
        CHECK(rc == IFS_FS_OK && !memcmp(got, expected, n));
        offset += n;
    }
    CHECK(core->read(mount, path, offset, NULL, 0) == IFS_FS_OK);
    CHECK(core->read(mount, path, offset, got, 1) == IFS_FS_INVALID);
    CHECK(!close(fd));
    return 0;
}
int main(int argc, char **argv)
{
    CHECK(argc == 6);
    void *so = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!so)
        fprintf(stderr, "%s\n", dlerror());
    CHECK(so);
    IfsFsModuleApiEntryV2 fn = NULL;
    void *symbol = dlsym(so, IFS_FS_COMMON_EXPORT_V2);
    CHECK(symbol && sizeof(fn) == sizeof(symbol));
    memcpy(&fn, &symbol, sizeof(fn));
    const IfsFsModuleApiV2 *api = fn();
    CHECK(ifs_fs_api_v2_valid(api, "btrfs"));
    const IfsFsDefragOpsV2 *defrag=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_DEFRAG);
    const bool hosted=(api->runtime_profiles&IFS_FS_PROFILE_HOSTED)!=0;
    CHECK(hosted?
          (defrag && defrag->header.capabilities==IFS_FS_DEFRAG_ALL &&
           defrag->map && defrag->plan && defrag->execute && defrag->verify):!defrag);
    const IfsFsCoreOpsV2 *core = (const void *)ifs_fs_group_v2(api, IFS_FS_GROUP_CORE);
    const IfsFsVolumeOpsV2 *vol = (const void *)ifs_fs_group_v2(api, IFS_FS_GROUP_VOLUME);
    CHECK(core && core->stat && core->directory_entry && core->read && (!!core->write==hosted) && vol &&
          vol->query);
    Device device = {open(argv[2], O_RDONLY), (uint32_t)strtoul(argv[4], NULL, 10), 0};
    struct stat st;
    CHECK(device.fd >= 0 && !fstat(device.fd, &st));
    IfsFsHostRuntimeV2 host = {.abi_version = 2,
                               .structure_bytes = IFS_FS_HOST_V2_BASE_BYTES,
                               .volume_bytes = (uint64_t)st.st_size,
                               .capabilities = IFS_FS_HOST_READ_ONLY,
                               .logical_sector_bytes = device.sector,
                               .physical_sector_bytes = device.sector,
                               .maximum_transfer_bytes = 16384,
                               .context = &device,
                               .read_at = read_at,
                               .allocate = alloc,
                               .release = drop};
    void *mount = NULL, *second = NULL;
    uint32_t variant = 0;
    IfsFsVolumeInfoV2 info = {.structure_bytes = sizeof(info)};
    int rc=core->probe(&host,&variant);
    if(!strcmp(argv[5],"bad-tree"))CHECK(rc==IFS_FS_CORRUPT && !variant);
    else CHECK(rc==IFS_FS_OK && variant==1);
    rc = core->mount(&host, &mount, &info);
    if (!strcmp(argv[5], "bad-tree")) {
        CHECK(rc == IFS_FS_CORRUPT && !mount);
        goto done;
    }
    if (rc != IFS_FS_OK)
        fprintf(stderr, "mount returned %d\n", rc);
    CHECK(rc == IFS_FS_OK && mount && info.total_bytes <= host.volume_bytes);
    /* Independent superblock field read, not the namespace parser. */
    char expected_label[257]={0},actual_label[257]={0};
    uint32_t label_bytes=UINT32_MAX;
    CHECK(pread(device.fd,expected_label,256u,65536u+299u)==256);
    CHECK(vol->label && vol->set_label &&
          vol->label(mount,actual_label,sizeof(actual_label),&label_bytes)==IFS_FS_OK &&
          label_bytes==strlen(expected_label) && !strcmp(actual_label,expected_label));
    CHECK(vol->set_label(mount,"ReadOnlyForbidden")==IFS_FS_ACCESS);
    if (!strcmp(argv[5], "compressed-tail")) {
        CHECK(!check_file(core, mount, argv[3], "vmlinuz"));
    } else if (!strcmp(argv[5], "bad-data")) {
        uint8_t byte;
        CHECK(core->read(mount, "/boot/vmlinuz", 0, &byte, 1) == IFS_FS_CORRUPT);
    } else {
        CHECK(!strcmp(argv[5], "clean") || !strcmp(argv[5], "single-bad-tree"));
        CHECK(core->mount(&host, &second, &info) == IFS_FS_OK && second && second != mount);
        CHECK(core->unmount(second) == IFS_FS_OK && vol->query(second, &info) == IFS_FS_INVALID);
        char name[256];
        IfsFsEntryV2 e = {
            .structure_bytes = sizeof(e), .name = name, .name_capacity = sizeof(name)};
        CHECK(core->stat(mount, "/", &e) == IFS_FS_OK && e.type == IFS_FS_ENTRY_DIRECTORY);
        CHECK(core->stat(mount, "/boot/missing", &e) == IFS_FS_NOT_FOUND);
        const IfsFsMetadataOpsV2 *meta=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_METADATA);
        IfsFsMetadataV2 metadata={.structure_bytes=sizeof(metadata)};
        CHECK(meta && meta->get && (!!meta->set==hosted) &&
              (meta->header.capabilities&IFS_FS_META_GET_MODE));
        CHECK(meta->get(mount,"/boot/inline",&metadata)==IFS_FS_OK &&
              (metadata.mask&IFS_FS_METADATA_MODE) &&
              (metadata.mode&0170000u)==0100000u);
        char source_path[1024];
        struct stat source_stat;
        CHECK(snprintf(source_path,sizeof(source_path),"%s/boot/inline",argv[3])<(int)sizeof(source_path));
        CHECK(!stat(source_path,&source_stat));
        CHECK(metadata.mode==(uint32_t)source_stat.st_mode);
        CHECK(meta->get(mount,"/boot/missing",&metadata)==IFS_FS_NOT_FOUND);
        CHECK(meta->get(second,"/",&metadata)==IFS_FS_INVALID);
        if (access(argv[3], R_OK) == 0) {
            char check_path[1024];
            CHECK(snprintf(check_path, sizeof(check_path), "%s/many", argv[3]) <
                  (int)sizeof(check_path));
            if (access(check_path, R_OK) == 0) {
                CHECK(core->stat(mount, "/many/file-511", &e) == IFS_FS_OK && e.size_bytes == 4);
                char content[4];
                CHECK(core->read(mount, "/many/file-511", 0, content, 4) == IFS_FS_OK &&
                      !memcmp(content, "511\n", 4));
            }
        }
        unsigned seen = 0;
        for (uint32_t i = 0;; ++i) {
            rc = core->directory_entry(mount, "/boot", i, &e);
            if (rc == IFS_FS_END)
                break;
            CHECK(rc == IFS_FS_OK && i < 4);
            if (!strcmp(name, "vmlinuz"))
                seen |= 1;
            else if (!strcmp(name, "initramfs"))
                seen |= 2;
            else if (!strcmp(name, "inline"))
                seen |= 4;
            else if (!strcmp(name, "sparse"))
                seen |= 8;
            else
                CHECK(0);
        }
        CHECK((seen & 15) == 15);
        /* The existing reader pin must survive a reentrant unmount from
         * actual host I/O. A cache hit need not invoke the callback. */
        active_volume=mount;
        unmount_during_read=core;
        observed_unmount=IFS_FS_INVALID;
        CHECK(!check_file(core, mount, argv[3], "vmlinuz") &&
              !check_file(core, mount, argv[3], "initramfs") &&
              !check_file(core, mount, argv[3], "inline"));
        CHECK(!unmount_during_read && observed_unmount==IFS_FS_BUSY);
        if (seen & 8)
            CHECK(!check_file(core, mount, argv[3], "sparse"));
        if(defrag) {
            CHECK(core->stat(mount,"/boot/vmlinuz",&e)==IFS_FS_OK);
            uint64_t logical=0u;
            for(uint64_t page=0u;;++page) {
                IfsFsExtentV2 extent={0};
                uint32_t count=99u;
                int status=defrag->map(mount,"/boot/vmlinuz",page,&extent,1u,&count);
                if(status==IFS_FS_END) { CHECK(!count); break; }
                CHECK(status==IFS_FS_OK && count==1u && extent.logical_offset==logical &&
                      extent.length && extent.length<=e.size_bytes-logical);
                unsigned char expected[4096],actual[4096];
                uint32_t bytes=extent.length<sizeof(expected)?(uint32_t)extent.length:sizeof(expected);
                CHECK(core->read(mount,"/boot/vmlinuz",logical,expected,bytes)==IFS_FS_OK);
                CHECK(pread(device.fd,actual,bytes,(off_t)extent.physical_offset)==(ssize_t)bytes);
                CHECK(!memcmp(expected,actual,bytes));
                logical+=extent.length;
            }
            CHECK(logical==e.size_bytes);
            IfsFsExtentV2 extent={0};
            uint32_t count=99u;
            CHECK(defrag->map(mount,"/boot/missing",0u,&extent,1u,&count)==IFS_FS_NOT_FOUND && !count);
        }
        strcpy(name, "sentinel");
        e.name_capacity = 2;
        CHECK(core->stat(mount, "/boot/inline", &e) == IFS_FS_NO_SPACE &&
              !strcmp(name, "sentinel"));
        device.fail = 1;
        uint8_t byte;
        CHECK(core->read(mount, "/boot/vmlinuz", 0, &byte, 1) == IFS_FS_IO_ERROR);
        device.fail = 0;
    }
    CHECK(core->unmount(mount) == IFS_FS_OK && core->unmount(mount) == IFS_FS_INVALID);
done:
    CHECK(!close(device.fd) && !dlclose(so));
    return 0;
}
