# Btrfs Design and Ownership

## Current production architecture

The independent `BTRFS.so` is the canonical installed filesystem provider. The current native hosted descriptor exposes CORE create, rename, remove, write and truncate in addition to read operations; writable handles, metadata and link changes, xattrs/ACLs, volume maintenance (format, resize, trim, check, scrub and repair), snapshot management, allocation maps and DEFRAG map/plan/execute/verify/recover are present. The freestanding descriptor excludes hosted mutation and relocation; it includes read handles, read metadata and snapshot listing. These are source-level operation declarations, not proof that all Btrfs features or media profiles are supported. The actual native engine, per-operation refusal paths and independent qualification govern supported scope. The canonical entry point is `infiltrator_filesystem_api_v2`. Consumers must negotiate the actual profile and operation masks and use bounded, partition-relative host I/O. A source-level callback does not by itself establish that every format variant or host profile is qualified.

The hosted and freestanding profiles are qualified separately. Only the shared object and its technical PDF are installed by the filesystem package; the native RUN downloads its exact source revision. No separate per-format kernel or EFI driver or FUSE substitute is a production delivery path. See the [current README](../../../README.md) and [migration evidence](../../../MIGRATION_STATUS.md) for exact scope and qualification. The inherited design and source-ownership record below is historical where it describes older source layouts, implementation status or adapters; it remains valuable for format semantics and attribution.

## Historical design and source record

> **Working source (23 October 2026).** This filesystem's `linux/` directory contains the actual copied Linux implementation source, preserved with its original attribution and available for direct modification. It is not a replaceable research-only reference tree. The old independently-rewrite-first policy and any old directory-layout/refresh language below are historical, not a restriction on editing this working baseline. Only explicitly qualified drivers appear in `data/native-filesystems.tsv`.


## Classification

Btrfs is a conventional local copy-on-write filesystem with checksums,
snapshots/subvolumes and multi-device capabilities. It belongs in the normal
canonical-engine architecture.

## Historical state

Btrfs was originally documented as **imported-source development state**. The source under
`linux/` is the pinned upstream Linux implementation and is not
project-authored Filesystems code.

The reference tree is intentionally preserved with upstream filenames,
licences, copyright and subsystem boundaries.

## Historical directory contract

While Btrfs remains in imported-source development state, the filesystem root contains only
`DESIGN.md` and `linux/`; the copied Linux tree remains under
`linux/` with upstream filenames and boundaries intact. The future
`core/`, `linux/` and `windows/` directories are created only when an
independent rewrite actually begins. `kernel/` and `userspace/` are not valid
shortcuts around that promotion boundary.

CI enforces this present-state layout and rejects accidental linkage of the
reference tree into the production CMake graph.

## Target layout

```text
native/filesystems/btrfs/
  DESIGN.md
  core/                 canonical Btrfs filesystem semantics
  linux/                thin Linux VFS/module adapter
  windows/              thin Windows IFS/WDK adapter when implemented
  linux/      pinned upstream Linux evidence
```

## Canonical ownership

The future host-neutral core owns Btrfs-defined structures and behaviour:
superblocks/chunk trees, key and B-tree semantics, extents/backreferences,
checksums, copy-on-write transactions, subvolumes/snapshots, device/chunk
mapping, allocation, compression format handling, namespace/metadata rules and
filesystem-defined recovery/repair invariants.

Linux folios, bios, workqueues, VFS objects, kernel locking and mount/module
lifetime remain Linux-adapter concerns.

## File-boundary rule

Upstream files such as `ctree.c`, `inode.c`, `extent-tree.c`,
`tree-log.c`, `volumes.c` and related headers remain reference filenames.
Project-authored files must be cut around Filesystems ownership and
portable invariants rather than copied/renamed from Linux.

## Promotion sequence

The rewrite begins with bounded format/feature decoding and read-only tree,
chunk/device and extent traversal, qualified against independent images and
malformed-media cases. Mutation, snapshots/subvolumes, multi-device writes and
repair require separate durability/recovery qualification before they can be
claimed.

A Linux adapter and any future Windows adapter must consume the same core.

## Failure policy

Unsupported incompatibility features, invalid tree keys/levels, checksum
failures, contradictory chunk/device maps, out-of-range extents and unsafe
transaction/log state fail closed.

## Copied implementation provenance

The editable `linux/` source contains original implementation code copied from the pinned Linux v6.12.107 source baseline. Original copyright, licence and attribution remain part of that code. Source refresh is not automatic and must never replace Filesystems modifications. Promotion into a managed native module requires its own host-integration and runtime qualification.
