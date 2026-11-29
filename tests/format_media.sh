#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
for sector in 512 4096; do
    "$1" "$2" "$work/$sector.img" 1 "$sector"
    # The provider performs the format and all mutations. The independent
    # canonical checker must agree with the resulting on-disk structures.
    checker=${3:-btrfs}
    "$checker" check --readonly "$work/$sector.img"
done
