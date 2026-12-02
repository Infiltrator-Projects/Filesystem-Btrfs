# Btrfs implementation and qualification

## Current source-level operation scope

The current native hosted descriptor exposes CORE create, rename, remove, write and truncate in addition to read operations; writable handles, metadata and link changes, xattrs/ACLs, volume maintenance (format, resize, trim, check, scrub and repair), snapshot management, allocation maps and DEFRAG map/plan/execute/verify/recover are present. The freestanding descriptor excludes hosted mutation and relocation; it includes read handles, read metadata and snapshot listing. These are source-level operation declarations, not proof that all Btrfs features or media profiles are supported. The actual native engine, per-operation refusal paths and independent qualification govern supported scope.

## Historical qualification checkpoints

| Target | Evidence |
| --- | --- |
| Published v1.0.11 | The Debian carrier provides a hosted metadata probe and mount. It has no freestanding namespace payload. |
| Current source | Both profiles share the CRC32C verifier, logical-to-physical chunk mappings and bounded tree reader. Both use the Common V2 descriptor. |
| Current production implementation | Canonical Common V2 authenticates all member devices; maps SINGLE, DUP, RAID0/1/1C3/1C4/10/5/6; performs mirrored and parity recovery; writes native CoW transactions, checksums, shared backreferences and P/Q parity; and publishes member-specific device items and superblocks. Snapshot and relocation operations use the same transaction engine. Implementation complete — testing pending. |
| Real image | `btrfs-carrier-and-firmware-real-media` compares every byte through CORE, tests directory enumeration and distinct session handles, and repeats on 512-byte and 4096-byte logical sectors. |
| Damaged media | The test damages both root-tree replicas on one copy and a different byte in a requested file sector on another. The metadata and data checks must return `IFS_FS_CORRUPT`. Injected host read failure must return `IFS_FS_IO_ERROR`. |
| Image preservation | The test opens images read-only and checks their SHA-256 digests after exercising both profiles. |
| Consumer qualification | At this checkpoint, validation and kernel/initramfs reads through the rebuilt Infiltrator BOOT and new release publication were pending. Consult subsequent exact-release and integration records. |
