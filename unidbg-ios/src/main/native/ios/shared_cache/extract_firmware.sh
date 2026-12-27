#!/bin/bash
# Takes what DarwinEmulatorBuilder.setFirmware() needs out of the firmware of a device: the dyld shared cache, which has all
# libraries of the system, and the files that these read. It needs macOS for the disk image.
#
#   extract_firmware.sh iPhone_4.0_64bit_12.5.8_16H88_Restore.ipsw DIRECTORY [PATH...]
#
# This one is the last system of the iPhone 5s, and the one that unidbg is tested with. Apple still offers it:
# https://api.ipsw.me/v4/device/iPhone6,2?type=ipsw has the link, and Finder keeps what it has downloaded in
# "~/Library/iTunes/iPhone Software Updates". The files belong to Apple, so do not pass them on.
#
# DIRECTORY gets 1.6 GB. More of the system can be named as PATH, such as System/Library/Fonts (260 MB) for text that is drawn or
# System/Library/PrivateFrameworks (930 MB); of the frameworks these are the resources, their code is in the cache.
set -e
[ $# -ge 2 ] || { sed -n '2,/^set/p' "$0" | grep '^#' | cut -c3-; exit 1; }
ipsw=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
mkdir -p "$2"
directory=$(cd "$2" && pwd)
shift 2

work=$(mktemp -d "$directory/.extract.XXXXXX")
trap 'hdiutil detach "$work/system" > /dev/null 2>&1 || true; rm -rf "$work"' EXIT
mkdir "$work/system"
unzip -q "$ipsw" BuildManifest.plist -d "$work"
image=$(plutil -extract BuildIdentities.0.Manifest.OS.Info.Path raw "$work/BuildManifest.plist")
echo "Unpack the system: $image"
unzip -q "$ipsw" "$image" -d "$work"
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$work/system" "$work/$image" > /dev/null

for path in System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64 System/Library/CoreServices/SystemVersion.plist \
    System/Library/CoreServices/MobileCoreTypes.bundle \
    System/Library/Frameworks System/Library/Security System/Library/SystemConfiguration private/etc etc usr/share "$@"; do
  echo "Copy $path"
  mkdir -p "$directory/$(dirname "$path")"
  rm -rf "${directory:?}/$path"
  if [ -L "$work/system/$path" ]; then
    cp -P "$work/system/$path" "$directory/$path"
  else
    ditto --noacl --noextattr --noqtn "$work/system/$path" "$directory/$path"
  fi
done

# On a device this leads to what an update of the time zones has put into /var, and to these files without one
rm -f "$directory/usr/share/zoneinfo"
ln -s zoneinfo.default "$directory/usr/share/zoneinfo"
mkdir -p "$directory/private/var/db/timezone"
ln -sfn private/var "$directory/var"
ln -sfn ../../../../usr/share/zoneinfo.default "$directory/private/var/db/timezone/zoneinfo"
chmod -R u+w "$directory"/* # not what is hidden: the system is still mounted there
echo "$(plutil -extract ProductVersion raw "$directory/System/Library/CoreServices/SystemVersion.plist") is in $directory"
