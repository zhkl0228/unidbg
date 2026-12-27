"""Writes the files of build_system_image.sh into the volume that is mounted at the directory given."""
import ctypes
import hashlib
import os
import stat
import struct
import sys
import zlib

BLOCK_SIZE = 0x10000

libc = ctypes.CDLL(None, use_errno=True)
libc.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]

root = sys.argv[1]


def write(path, data):
    with open(os.path.join(root, path), 'wb') as file:
        file.write(data)


def set_attribute(path, name, value):
    if libc.setxattr(path.encode(), name, value, len(value), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), path)


def pack_block(block):
    packed = zlib.compress(block, 9)
    return packed if len(packed) < len(block) else b'\xff' + block  # which is not packed


def make_resource_fork(data):
    blocks = [pack_block(data[i:i + BLOCK_SIZE]) for i in range(0, len(data), BLOCK_SIZE)]
    table = struct.pack('<I', len(blocks))
    offset = 4 + 8 * len(blocks)
    for block in blocks:
        table += struct.pack('<II', offset, len(block))
        offset += len(block)
    resource = table + b''.join(blocks)
    resources = bytes(24) + struct.pack('>HHH4sIIII', 0x1c, 0x32, 0, b'cmpf', 0xa, 0x1ffff, 0, 0)
    header = struct.pack('>IIII', 0x100, 0x104 + len(resource), 4 + len(resource), len(resources))
    return header.ljust(0x100, b'\0') + struct.pack('>I', len(resource)) + resource + resources


ATTRIBUTES = {3: lambda data: zlib.compress(data, 9), 4: lambda data: b'', 9: lambda data: b'\xcc' + data}


def write_packed(name, data, kind):
    """A file that the file system has packed (decmpfs): into its attribute (3), or into its resource fork (4). Or has put there as it is (9)."""
    write(name, b'')
    path = os.path.join(root, name)
    if kind == 4:
        set_attribute(path, b'com.apple.ResourceFork', make_resource_fork(data))
    set_attribute(path, b'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', kind, len(data)) + ATTRIBUTES[kind](data))
    os.chflags(path, stat.UF_COMPRESSED)
    with open(path, 'rb') as file:
        assert file.read() == data, name + ' is not what macOS reads'


def make_noise(size):
    return b''.join(hashlib.sha256(b'%d' % i).digest() for i in range(size // 32))


os.makedirs(os.path.join(root, 'folder/inner'))
write('folder/plain.txt', b'plain\n')
write('folder/empty.txt', b'')
write('folder/inner/deep.txt', b'deep\n')
write_packed('small.txt', b'packed into the attribute\n' * 40, 3)
write_packed('raw.txt', b'not packed\n', 9)
write_packed('large.txt', b'packed into the resource fork\n' * 5000 + make_noise(96000) + b'the last block\n' * 1000, 4)
os.symlink('folder/plain.txt', os.path.join(root, 'link'))
os.symlink('/folder/inner', os.path.join(root, 'folder/absolute'))
os.symlink('../inner/../plain.txt', os.path.join(root, 'folder/inner/up'))
os.symlink('nowhere', os.path.join(root, 'broken'))
