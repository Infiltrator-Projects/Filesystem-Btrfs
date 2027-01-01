# Filesystem-Btrfs

## Offline engineering handbook

The [Btrfs handbook](docs/Btrfs.pdf) explores **Logical addresses and generations**. Its 42 pages include a worked image, annotated source, field tables, I/O traces, recovery exercises and a linked index.

The lab pins the provider source at [a6f66d6340c5](https://github.com/Infiltrator-Projects/Filesystem-Btrfs/tree/a6f66d6340c5ec6d4b8ea906a2038a8bec094266). It exercises the stated geometry. The project’s qualification limits still apply.

Save the original PDF and extract the attached `workshop.zip`. With the Linux development tools listed in the lab, run these commands from the checkout root using a fresh study directory.

```sh
mkdir study
pdfdetach -save 1 -o study/workshop.zip docs/Btrfs.pdf
cd study
unzip -q workshop.zip
sh run.sh
python3 construct.py empty
python3 construct.py example
cmp example.img specimen.img
```

The Python constructors use the recorded sector placements for this example. The separate compiled exercise calculates the layout through the formatter. Both work on new regular files without network access. See `START.txt` and `ORIGIN` in the attachment for prerequisites and source revisions.

## Mandatory original operating-system compatibility

**Modern implementation; original filesystem behaviour; complete native compatibility.** This is a binding engineering requirement for this provider, not a claim that qualification is already complete.

- The authoritative target is the original on-disk format and the original operating system(s) for each supported historical version and variant. Use original specifications, manuals, reference implementations and observed original-system behaviour; a modern driver or utility is an independent oracle, not a substitute for the original system.
- Media created or modified by the Common V2 provider must be recognised and usable by the original system, and original-system media must be usable by the provider. Verify bidirectional creation, reading, writing, modification, remounting and native checking/repair wherever applicable. For non-file formats, apply the equivalent native lifecycle and semantics.
- Preserve native signatures, structures, allocation rules, metadata, names, limits, feature flags, ordering, recovery semantics and variant boundaries. Implement every applicable original feature; do not invent unsupported features or silently substitute another format. Default to the original-compatible profile; later legitimate native variants must be explicitly selected where necessary.
- Better algorithms, caching, memory management, indexing, allocation and defragmentation are encouraged only when their externally observable behaviour and resulting media remain fully compatible. No private on-disk journals, reserved-field markers, proprietary extensions or modernised format semantics. Do not consume reserved space contrary to original rules.
- The production implementation remains the canonical Common V2 shared object; no kernel VFS/FUSE, external formatter or alternate production engine may substitute for it. External implementations may be used as independent test oracles only.
- Qualification must include original-system interoperability on genuine hardware or an authentic original OS running in emulation/virtualisation, including both media origins, native limits and variants, and applicable native recovery/maintenance. Record OS/version, geometry, exact source revision, operations, evidence and limitations. Modern-tool exchange, internal tests, packaging, and publication are separate evidence; none alone establishes original-system parity. Never weaken tests or report unsupported operations as successful.
- Treat any discovered incompatibility as a defect, even after a stable release. Keep implementation completion, original-system interoperability and release status distinct; explicitly record unverified scope and do not claim full compatibility before it is demonstrated.


## Single driver

Linux and Boot load the same self-contained Common V2 ELF. The host supplies memory and disk I/O. A read-only host cannot issue writes. The module contains native zlib, LZO1X and Zstandard readers and writers. It uses the Infiltrator Libraries headers during compilation and has no shared library imports. The media tests use btrfs-progs as an independent verifier.

## 1. Purpose and format scope

Btrfs, with native copy-on-write tree structures. This repository owns the format-specific implementation of `BTRFS.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

Superblocks, chunk mappings and B-trees describe logical addresses and allocation; the reader validates tree identity, generation, key ordering, lengths and CRC32C, rejecting impossible root and log tree levels. The canonical Common V2 reader authenticates the complete native device set and maps SINGLE, DUP, RAID0, RAID1, RAID1C3, RAID1C4, RAID10, RAID5 and RAID6 chunks. It selects valid mirrors, reconstructs missing RAID5/6 data, and verifies regular and compressed extents through the checksum tree, including partial-sector reads. Inline data is protected by leaf checksums; sparse and preallocated extents read as zeroes.

## 3. Common V2 implementation and capabilities

The Common V2 descriptor exposes CORE create, rename, remove, write and truncate in addition to read operations; writable handles, metadata and link changes, xattrs/ACLs, volume maintenance (format, resize, trim, check, scrub and repair), snapshot management, allocation maps and DEFRAG map/plan/execute/verify/recover are present. Boot supplies a read-only host to the same descriptor. Filesystem updates require an appropriate writable host. These are source-level operation declarations, not proof that all Btrfs features or media profiles are supported. The actual native engine, per-operation refusal paths and independent qualification govern supported scope. The canonical entry point is `infiltrator_filesystem_api_v2`. Consumers must negotiate the actual profile and operation masks and use bounded, partition-relative host I/O. A source-level callback does not by itself establish that every format variant or host profile is qualified.

## 4. Integrity, mutation, allocation and recovery

The tested large-volume layout uses separate data and metadata block groups. The formatter and transaction allocator keep tree nodes out of file data. The hosted planner supports 10 percent free growth gaps on the qualified dedicated data layout. Validation includes payload comparison, physical extent checks and independent read-only data checksum verification. This result does not qualify every RAID or snapshot configuration.

Hosted mutations use native copy-on-write transactions, delayed-reference/backreference updates, checksum publication and member-specific superblock/device items. Mirrored and striped writes are placed through the native chunk map; RAID5/6 writes update P/Q parity and scrub can reconstruct or repair damaged data and parity stripes. Snapshot create/delete/revert and file relocation publish replacement roots before retiring old extents. Active tree-log replay, encrypted extents, unsupported feature bits and unsupported tree shapes remain fail-closed rather than being approximated. The formatter deliberately creates the documented single-device profile; mounting and mutation support authenticated multi-device media. For destructive operations, require the applicable exclusive writable host, durability contract and format-specific validation. Never silently substitute a kernel or FUSE driver or treat a rejected or unavailable operation as success.

## 5. Build, installation and release

The target installation is `/System/Libraries/Filesystems/Btrfs.so` and `/System/Resources/Manuals/Filesystems/Btrfs.pdf`. The project release policy is a portable amd64 DEB and a CPU-native source-first RUN, with GitHub's automatic source archive; do not treat this policy statement as verification of the current installer payload. The release workflow is the authoritative executable build and package specification. Historical adapters and test artifacts are not additional production filesystem authorities.

## 6. Qualification and limitations

[Recorded qualification workflow](https://github.com/Infiltrator-Projects/Filesystem-Btrfs/actions/runs/45520083239) · [Current workflows](https://github.com/Infiltrator-Projects/Filesystem-Btrfs/actions?query=branch%3Amain). A successful workflow establishes the tested scope only, not complete original-format parity, physical-media crash safety, or production BOOT/kernel integration. Use disposable images for destructive qualification.

## 7. Technical references and provenance

- [Provider implementation](module/btrfs_v2_probe.c)
- [Native design or source provenance](native/filesystems/btrfs/DESIGN.md)
- [Migration and source history](MIGRATION_STATUS.md)
- [Earlier compact edition drawing source](docs/Btrfs.pdfstreams) and [PDF](docs/Btrfs.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/Btrfs-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The earlier manual is retained as a historical appendix in the PDF.
