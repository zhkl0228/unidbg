"""Writes the files of build_system_image.sh into the volume that is mounted at the directory given; with "sealed" only what a volume has that
apfs_prepare_cryptex takes: no file that is packed into its attribute."""
import ctypes
import hashlib
import os
import stat
import struct
import sys
import zlib

BLOCK_SIZE = 0x10000
COMPRESSION_LZBITMAP = 0x702  # since macOS 13

libc = ctypes.CDLL(None, use_errno=True)
libc.setxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int]

compression = ctypes.CDLL('libcompression.dylib')
compression.compression_encode_buffer.restype = ctypes.c_size_t
compression.compression_encode_buffer.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]

root = sys.argv[1]
sealed = sys.argv[2:] == ['sealed']


def write(path, data):
    os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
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


def pack_bitmap_block(block):
    packed = ctypes.create_string_buffer(len(block))
    size = compression.compression_encode_buffer(packed, len(packed), block, len(block), None, COMPRESSION_LZBITMAP)
    return packed.raw[:size] if size > 0 else b'\xff' + block


def make_bitmap_fork(data):
    blocks = [pack_bitmap_block(data[i:i + BLOCK_SIZE]) for i in range(0, len(data), BLOCK_SIZE)]
    offsets = [4 * (len(blocks) + 1)]
    for block in blocks:
        offsets.append(offsets[-1] + len(block))
    return struct.pack('<%dI' % len(offsets), *offsets) + b''.join(blocks)


ATTRIBUTES = {3: lambda data: zlib.compress(data, 9), 9: lambda data: b'\xcc' + data}
RESOURCE_FORKS = {4: make_resource_fork, 14: make_bitmap_fork}


def write_packed(name, data, kind):
    """A file that the file system has packed (decmpfs): into its attribute (3), or into its resource fork (4, 14). Or has put there as it is (9)."""
    write(name, b'')
    path = os.path.join(root, name)
    if kind in RESOURCE_FORKS:
        set_attribute(path, b'com.apple.ResourceFork', RESOURCE_FORKS[kind](data))
    set_attribute(path, b'com.apple.decmpfs', b'fpmc' + struct.pack('<IQ', kind, len(data)) + (ATTRIBUTES[kind](data) if kind in ATTRIBUTES else b''))
    os.chflags(path, stat.UF_COMPRESSED)
    with open(path, 'rb') as file:
        assert file.read() == data, name + ' is not what macOS reads'


def make_noise(size):
    return b''.join(hashlib.sha256(b'%d' % i).digest() for i in range(size // 32))


write('folder/plain.txt', b'plain\n')
write('folder/empty.txt', b'')
write('folder/inner/deep.txt', b'deep\n')
write_packed('large.txt', b'packed into the resource fork\n' * 5000 + make_noise(96000) + b'the last block\n' * 1000, 4)
write_packed('bitmap.txt', b''.join(b'line %d\n' % (i * i) for i in range(10000))[:BLOCK_SIZE] + make_noise(BLOCK_SIZE) + b'the last block\n' * 1000, 14)
if not sealed:
    write_packed('small.txt', b'packed into the attribute\n' * 40, 3)
    write_packed('raw.txt', b'not packed\n', 9)
os.symlink('folder/plain.txt', os.path.join(root, 'link'))
os.symlink('/folder/inner', os.path.join(root, 'folder/absolute'))
os.symlink('../inner/../plain.txt', os.path.join(root, 'folder/inner/up'))
os.symlink('nowhere', os.path.join(root, 'broken'))
image = b'cryptex' if sealed else b'system'
write('System/Library/CoreServices/SystemVersion.plist', image)
write('usr/lib/%s.dylib' % image.decode(), image)
if sealed:
    for suffix in '', '.01', '.symbols':
        write('System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64' + suffix, b'cache' + suffix.encode())
