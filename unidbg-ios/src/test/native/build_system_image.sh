#!/bin/bash
# Makes system.dmg of FirmwareImageTest, on a Mac: a system image as it is in an IPSW, with the kinds of files that one has. system_lzfse.dmg
# has the same, packed as since iOS 13. cryptex.dmg.gz is like the second image of iOS 16 and later: only a container of APFS, whose volume is sealed.
# encrypted.dmg.aea is the same container as since iOS 18, in smaller blocks, and encrypted_image.pem what the address in it leads to.
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'hdiutil detach "$work/system" > /dev/null 2>&1 || true; rm -rf "$work"' EXIT
mkdir "$work/system"
hdiutil create -size 3m -volname System -fs "Case-sensitive APFS" "$work/writable.dmg"
hdiutil attach -nobrowse -noautoopen -mountpoint "$work/system" "$work/writable.dmg"
python3 system_image.py "$work/system"
sync
hdiutil detach "$work/system"
hdiutil convert "$work/writable.dmg" -format UDZO -imagekey zlib-level=9 -ov -o ../resources/example_binaries/system.dmg
hdiutil convert ../resources/example_binaries/system.dmg -format ULFO -ov -o ../resources/example_binaries/system_lzfse.dmg

hdiutil create -size 3m -layout NONE -volname Cryptex -fs "Case-sensitive APFS" "$work/cryptex.dmg"
hdiutil attach -nobrowse -noautoopen -mountpoint "$work/system" "$work/cryptex.dmg"
python3 system_image.py "$work/system" sealed
sync
hdiutil detach "$work/system"
volume=$(hdiutil attach -nomount "$work/cryptex.dmg" | awk '/41504653/ {print $1}')
/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_prepare_cryptex -p -M "$work/hash.bin" "$volume"
hdiutil detach "$volume"
gzip -9 -n -c "$work/cryptex.dmg" > ../resources/example_binaries/cryptex.dmg.gz

binaries=../resources/example_binaries
swift image_key.swift "$work"
cp "$work/private.pem" "$binaries/encrypted_image.pem"
printf '%s' file:src/test/resources/example_binaries/encrypted_image.pem > "$work/address"
aea encrypt -profile hkdf_sha256_aesctr_hmac__symmetric__none -b 4k -key "$work/image.key" -i "$work/cryptex.dmg" -o "$binaries/encrypted.dmg.aea" \
  -auth-data-key com.apple.wkms.fcs-response -auth-data "$work/response.json" -auth-data-key com.apple.wkms.fcs-key-url -auth-data "$work/address"
