#!/usr/bin/env python3
"""Writes the export tries of libraries again without empty edges.

Older linkers give a name that is the beginning of another one, like _open and _openat, a node of its own behind an edge
without any text. dyld follows such an edge, but the gadget of Frida skips it and does not find the export then.
A library without any stays as it is, and so does any other file.
"""
import struct
import sys

LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_DYLD_EXPORTS_TRIE = 0x22, 0x80000022, 0x80000033
CPU_TYPE_ARM64 = 0x100000c


def read_uleb(data, position):
    value = shift = 0
    while True:
        byte = data[position]
        position += 1
        value |= (byte & 0x7f) << shift
        shift += 7
        if byte < 0x80:
            return value, position


def uleb(value):
    result = bytearray()
    while value >= 0x80:
        result.append(value & 0x7f | 0x80)
        value >>= 7
    result.append(value)
    return bytes(result)


def find_image(data):
    """Returns where the image for arm64 begins, if there is one."""
    if data[:4] == b'\xcf\xfa\xed\xfe':
        return 0
    if data[:4] != b'\xca\xfe\xba\xbe':
        return None
    for i in range(struct.unpack_from('>I', data, 4)[0]):
        cpu_type, _, offset, _, _ = struct.unpack_from('>5I', data, 8 + i * 20)
        if cpu_type == CPU_TYPE_ARM64:
            return offset
    return None


def find_trie(data, image):
    command = image + 32
    for _ in range(struct.unpack_from('<I', data, image + 16)[0]):
        kind, size = struct.unpack_from('<2I', data, command)
        if kind in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            offset, length = struct.unpack_from('<2I', data, command + 40)
            return image + offset, length
        if kind == LC_DYLD_EXPORTS_TRIE:
            offset, length = struct.unpack_from('<2I', data, command + 8)
            return image + offset, length
        command += size
    return image, 0


def read_trie(trie):
    """Returns what each name exports, and how many edges are empty."""
    exports, empty, pending = {}, 0, [(0, b'')]
    while pending:
        node, name = pending.pop()
        size, start = read_uleb(trie, node)
        if size:
            assert name not in exports, name
            exports[name] = trie[start:start + size]
        position = start + size + 1
        children = []
        for _ in range(trie[start + size]):
            end = trie.index(0, position)
            edge = trie[position:end]
            child, position = read_uleb(trie, end + 1)
            empty += not edge
            children.append((child, name + edge))
        pending.extend(reversed(children))
    return exports, empty


class Node:

    def __init__(self, names, depth):
        """names are sorted and begin with the same depth characters"""
        self.offset = 0
        self.name = names[0] if len(names[0]) == depth else None
        self.edges = []
        names = names[self.name is not None:]
        while names:
            group = [name for name in names if name[depth] == names[0][depth]]
            names = names[len(group):]
            end = depth + 1
            while end < len(group[0]) and all(name[:end + 1] == group[0][:end + 1] for name in group):
                end += 1
            self.edges.append((group[0][depth:end], Node(group, end)))

    def nodes(self):
        yield self
        for _, child in self.edges:
            yield from child.nodes()

    def encode(self, exports):
        export = exports.get(self.name, b'')
        return uleb(len(export)) + export + bytes([len(self.edges)]) + b''.join(edge + b'\0' + uleb(child.offset) for edge, child in self.edges)


def write_trie(exports):
    root, *nodes = Node(sorted(exports), 0).nodes()
    nodes.sort(key=lambda node: len(node.encode(exports)))  # small ones first: an offset below 0x4000 takes less space
    nodes.insert(0, root)
    moved = True
    while moved:
        moved, offset = False, 0
        for node in nodes:
            moved |= node.offset != offset
            node.offset = offset
            offset += len(node.encode(exports))
    return b''.join(node.encode(exports) for node in nodes)


for path in sys.argv[1:]:
    with open(path, 'rb') as file:
        data = file.read()
    image = find_image(data)
    if image is None:
        continue
    offset, length = find_trie(data, image)
    if not length:
        continue
    exports, empty = read_trie(data[offset:offset + length])
    if not empty:
        continue
    trie = write_trie(exports)
    assert read_trie(trie) == (exports, 0) and len(trie) <= length, path
    with open(path, 'wb') as file:
        file.write(data[:offset] + trie.ljust(length, b'\0') + data[offset + length:])
    print(f'{path}: {empty} empty edges of {len(exports)} exports')
