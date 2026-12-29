#!/usr/bin/env python3
"""Makes system_image.zip of SystemImageTest: the package of a tiny system as the Android SDK has one, with the kinds of files that one
has. It needs mke2fs and e2fsck of e2fsprogs."""
import io
import os
import struct
import subprocess
import tempfile
import zipfile

SECTOR = 512
MEGABYTE = 1 << 20
FEATURES = 'none,ext_attr,dir_index,filetype,extent,sparse_super,large_file,huge_file,uninit_bg,dir_nlink,extra_isize'
UUID = '01234567-89ab-cdef-0123-456789abcdef'
TIME = '1230768000'

LONG_DIRECTORY = 'a_directory_whose_name_is_long_enough_that_the_target_of_the_link_has_a_block'


def write(root, path, content):
    file = os.path.join(root, path)
    os.makedirs(os.path.dirname(file), exist_ok=True)
    with open(file, 'wb') as out:
        out.write(content)


def make_volume(root, size):
    """The file system of a directory, with the features that the tools of Android give it."""
    environment = dict(os.environ, E2FSPROGS_FAKE_TIME=TIME)
    for directory, _, files in os.walk(root):
        for file in files:
            os.utime(os.path.join(directory, file), (int(TIME), int(TIME)), follow_symlinks=False)
    with tempfile.TemporaryDirectory() as work:
        image = os.path.join(work, 'image')
        subprocess.run(['mke2fs', '-q', '-O', FEATURES, '-I', '256', '-b', '4096', '-m', '0', '-U', UUID, '-E', 'hash_seed=' + UUID + ',root_owner=0:0',
                        '-d', root, image, str(size // 4096)], check=True, env=environment)
        subprocess.run(['e2fsck', '-fyD', image], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # makes the index of directories
        with open(image, 'rb') as file:
            return file.read()


def make_zip(files, aligned=False):
    """A module has zeros up to a multiple of 4096 at its end, as the comment of the ZIP file."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as archive:
        for name, content, method in files:
            archive.writestr(zipfile.ZipInfo(name, (2009, 1, 1, 0, 0, 0)), content, method, 9)
    data = out.getvalue()
    if aligned:
        padding = -len(data) % 4096
        data = data[:-2] + struct.pack('<H', padding) + bytes(padding)
    return data


def make_module(name, files):
    with tempfile.TemporaryDirectory() as root:
        os.mkdir(os.path.join(root, 'lost+found'))
        for path, content in files.items():
            if isinstance(content, str):
                os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
                os.symlink(content, os.path.join(root, path))
            else:
                write(root, path, content)
        manifest = b'\x0a' + bytes([len(name)]) + name.encode() + b'\x10\x01'
        return make_zip([('apex_payload.img', make_volume(root, MEGABYTE // 4), zipfile.ZIP_STORED), ('apex_manifest.pb', manifest, zipfile.ZIP_DEFLATED)], True)


def make_system(root):
    write(root, 'system/build.prop', b'ro.build.id=TEST.1\nro.build.version.release=1.2\n')
    write(root, 'system/app/Example/Example.apk', b'left out')
    write(root, 'system/bin/sh', b'left out')
    write(root, 'system/etc/hosts', b'127.0.0.1 localhost\n')
    write(root, 'system/etc/' + LONG_DIRECTORY + '/target', b'the target of a long link\n')
    write(root, 'system/fonts/Font.ttf', b'a font')
    os.symlink('Font.ttf', os.path.join(root, 'system/fonts/Other.ttf'))
    write(root, 'system/framework/boot.jar', b'classes')
    write(root, 'system/framework/oat/arm64/services.odex', b'left out')
    write(root, 'system/lib64/libempty.so', b'')
    with open(os.path.join(root, 'system/lib64/libholes.so'), 'wb') as out:  # with more extents than an inode has place for
        for i in range(10):
            out.seek(i * 3 * 4096)
            out.write(b'block %d\n' % i * 455)
    os.symlink('/apex/com.android.one/lib64/libc.so', os.path.join(root, 'system/lib64/libc.so'))
    os.symlink('/apex/com.android.one/bin/tool', os.path.join(root, 'system/lib64/libtool.so'))
    for i in range(300):  # in more than one block of the directory
        write(root, 'system/usr/share/zoneinfo/Zone%03d' % i, b'zone %d' % i)
    os.symlink('../etc/' + LONG_DIRECTORY + '/target', os.path.join(root, 'system/usr/long'))
    os.symlink('/apex/com.android.two/etc', os.path.join(root, 'system/usr/directory'))
    one = make_module('com.android.one', {'lib64/libc.so': b'the C library', 'bin/tool': b'left out', 'etc/linker.config.pb': b'\x1a'})
    write(root, 'system/apex/com.android.one.apex', one)
    two = make_module('com.android.two', {'etc/icu/data.dat': b'data of ICU', 'etc/icu/link.dat': 'data.dat', 'javalib/two.jar': b'more classes'})
    write(root, 'system/apex/two.capex', make_zip([('original_apex', two, zipfile.ZIP_DEFLATED)], True))


def make_disk(partitions):
    """The partitions of Android in the one that is named super, behind another one."""
    start = 2 * MEGABYTE
    offset = MEGABYTE  # in super
    extents, names, content = b'', b'', b''
    for index, (name, data) in enumerate(partitions):
        names += struct.pack('<36s4I', name.encode(), 1, index, 1, 0)
        extents += struct.pack('<QIQI', len(data) // SECTOR, 0, (offset + len(content)) // SECTOR, 0)
        content += data
    tables = names + extents
    header = bytearray(128)
    struct.pack_into('<IHHI', header, 0, 0x414c5030, 10, 0, len(header))
    struct.pack_into('<I', header, 44, len(tables))
    struct.pack_into('<6I', header, 80, 0, len(partitions), 52, len(names), len(partitions), 24)
    geometry = bytearray(4096)
    struct.pack_into('<II', geometry, 0, 0x616c4467, 52)
    struct.pack_into('<3I', geometry, 40, 65536, 2, 4096)

    disk = bytearray(start + offset) + content
    struct.pack_into('<8s', disk, SECTOR, b'EFI PART')
    struct.pack_into('<QII', disk, SECTOR + 72, 2, 128, 128)
    for index, (name, first, end) in enumerate((('vbmeta', MEGABYTE, start), ('super', start, len(disk)))):
        struct.pack_into('<16s16sQQQ72s', disk, 2 * SECTOR + index * 128, b'type', b'id', first // SECTOR, end // SECTOR - 1, 0, name.encode('utf-16le'))
    disk[start + 4096:start + 3 * 4096] = geometry * 2
    disk[start + 3 * 4096:start + 3 * 4096 + len(header) + len(tables)] = header + tables
    return bytes(disk)


def main():
    with tempfile.TemporaryDirectory() as root:
        os.mkdir(os.path.join(root, 'lost+found'))
        make_system(root)
        system = make_volume(root, 4 * MEGABYTE)
        with open(os.path.join(root, 'system/build.prop'), 'rb') as file:
            properties = file.read()
    disk = make_disk([('system', system), ('product', bytes(MEGABYTE))])
    files = [('arm64-v8a/build.prop', properties, zipfile.ZIP_DEFLATED), ('arm64-v8a/system.img', disk, zipfile.ZIP_DEFLATED)]
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '../resources/system_image.zip'), 'wb') as out:
        out.write(make_zip(files))


main()
