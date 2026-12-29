#!/bin/bash
# Makes the disk images of AppImageTest, on a Mac: bash src/test/native/build_disk_images.sh
set -e
cd "$(dirname "$0")/../resources/example_binaries/macos"
OUT=$PWD/images
mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -r "$WORK"' EXIT

mkdir "$WORK/app"
cp -R Greeting.app "$WORK/app/"
ln -s /Applications "$WORK/app/Applications"

mkdir -p "$WORK/names/Names.app/Contents"
cd "$WORK/names/Names.app/Contents"
echo one > one.txt
ln one.txt two.txt
echo colon > a:b.txt # a slash on the volume
echo accent > é.txt  # which HFS Plus takes apart
cd "$WORK"

create() { # name, format, options
    local name=$1 format=$2
    shift 2
    hdiutil create -quiet -ov -volname Greeting -srcfolder app -format "$format" "$@" "$OUT/$name.dmg"
}

create hfs_zlib UDZO -fs HFS+
create hfs_bzip2 UDBZ -fs HFS+
create hfs_lzfse ULFO -fs HFS+
create hfs_lzma ULMO -fs HFS+
create hfsx ULMO -fs "Case-sensitive HFS+"
create partition_map ULMO -fs HFS+ -layout SPUD
create no_partitions ULMO -fs HFS+ -layout NONE
create apfs_zlib UDZO -fs APFS
create apfs_lzma ULMO -fs APFS
hdiutil create -quiet -ov -volname Names -srcfolder names -format ULMO -fs HFS+ -layout NONE "$OUT/names.dmg"
ls -l "$OUT"
