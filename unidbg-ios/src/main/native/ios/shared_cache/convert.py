#!/usr/bin/env python3
"""
Makes a library of its own out of an image of the shared cache of iOS 7, which has the only copy of the system's libraries.

    convert.py dyld_shared_cache_arm64 unidbg-ios/src/main/resources/ios/7.1 /System/Library/Frameworks/Security.framework/Security ...

The cache has to be as the firmware has it: a device that runs reads its own with the addresses that the kernel has moved.

What the cache builder did to the image is undone here:
 - it moved the segments apart, all data of the cache being together: they follow each other again
 - it resolved the pointers and dropped what they were made of: that is written again, from what the cache keeps to move itself
   (which words are pointers) and from the exports of the libraries that the image needs (what a pointer out of the image is)
 - it kept the name of each selector once for all images: the image has those that it lacks behind its link information
"""
import bisect
import collections
import mmap
import os
import struct
import sys

PAGE = 0x4000

LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xb
LC_LOAD_DYLIB = 0xc
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_SEGMENT_64 = 0x19
LC_REEXPORT_DYLIB = 0x8000001f
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
# LC_CODE_SIGNATURE, LC_SEGMENT_SPLIT_INFO, LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_DYLIB_CODE_SIGN_DRS, LC_LINKER_OPTIMIZATION_HINT
DROPPED_COMMANDS = {0x1d, 0x1e, 0x26, 0x29, 0x2b, 0x2e}

MH_DYLIB_IN_CACHE = 0x80000000
SECTION_HAS_CODE = 0x80000400
OBJC_OPTIMIZED_BY_CACHE = 8
METHODS_ARE_SORTED = 3

EXPORT_KIND_MASK = 3
EXPORT_ABSOLUTE = 2
EXPORT_REEXPORT = 8

SELECTOR_SECTIONS = {'__objc_selrefs', '__objc_const', '__objc_data', '__data'}

Segment = collections.namedtuple('Segment', 'name address size command')
Section = collections.namedtuple('Section', 'name segment address size flags')


def text(raw):
    return raw.rstrip(b'\0').decode()


def to_uleb(value):
    out = bytearray()
    while value > 127:
        out.append(value & 127 | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def aligned(size, to=PAGE):
    return (size + to - 1) & -to


class Cache:

    def __init__(self, path):
        with open(path, 'rb') as file:
            self.data = mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ)
        magic = self.data[:16]
        assert magic == b'dyld_v1   arm64\0', magic
        mappings, mapping_count, images, image_count = self.unpack('<4I', 0x10)
        self.mappings = [self.unpack('<3Q', mappings + 32 * i) for i in range(mapping_count)]  # address, size, offset
        self.addresses = {}
        for i in range(image_count):
            address, _, _, name, _ = self.unpack('<QQQII', images + 32 * i)
            self.addresses[self.string(name)] = address
        self.read_slide_info(*self.unpack('<Q', 0x38))
        self.images = {}

    def read_slide_info(self, offset):
        """For each page of the data the bits that tell which of its words are pointers"""
        version, pages, page_count, bitmaps, _, bitmap_size = self.unpack('<6I', offset)
        assert version == 1 and bitmap_size == 128
        self.pages = self.unpack('<%dH' % page_count, offset + pages)
        self.bitmaps = offset + bitmaps

    def unpack(self, form, offset):
        return struct.unpack_from(form, self.data, offset)

    def string(self, offset):
        return self.raw_string(offset).decode()

    def raw_string(self, offset):
        return self.data[offset:self.data.find(b'\0', offset)]

    def offset(self, address):
        for start, size, offset in self.mappings:
            if start <= address < start + size:
                return address - start + offset
        raise ValueError('address 0x%x is not in the cache' % address)

    def contains(self, address):
        return any(start <= address < start + size for start, size, _ in self.mappings)

    def pointer(self, address):
        return self.unpack('<Q', self.offset(address))[0]

    def is_data(self, address):
        start, size, _ = self.mappings[1]
        return start <= address < start + size

    def pointers(self, start, end):
        """The addresses of all pointers of a part of the data"""
        data = self.mappings[1][0]
        for page in range((start - data) >> 12, (end - 1 - data >> 12) + 1):
            offset = self.bitmaps + self.pages[page] * 128
            bits = int.from_bytes(self.data[offset:offset + 128], 'little')
            for i in range(1024):
                address = data + (page << 12) + i * 4
                if bits >> i & 1 and start <= address < end:
                    yield address

    def image(self, path):
        if path not in self.images:
            self.images[path] = Image(self, path)
        return self.images[path]

    def names(self):
        """What each address is exported as, by any of the images"""
        names = collections.defaultdict(list)
        for path in self.addresses:
            for name, address in self.image(path).exports.items():
                names[address].append(name)
        return names


class Image:

    def __init__(self, cache, path):
        self.cache = cache
        self.path = path
        self.address = cache.addresses[path]
        self.offset = cache.offset(self.address)
        magic, _, _, _, command_count, _, self.flags, _ = cache.unpack('<IiiIIIII', self.offset)
        assert magic == 0xfeedfacf
        self.commands = []
        self.dependencies = []  # command and path
        self.segments = []
        self.sections = []
        trie = (0, 0)
        offset = self.offset + 32
        for _ in range(command_count):
            command, size = cache.unpack('<2I', offset)
            self.commands.append((command, cache.data[offset:offset + size]))
            if command == LC_SEGMENT_64:
                self.add_segment(offset)
            elif command in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                trie = cache.unpack('<2I', offset + 40)
            elif command in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB):
                self.dependencies.append((command, cache.string(offset + cache.unpack('<I', offset + 8)[0])))
            elif command == LC_SYMTAB:
                self.symbols, _, self.strings, _ = cache.unpack('<4I', offset + 8)
            elif command == LC_DYSYMTAB:
                _, _, self.first_exported, self.exported_count = cache.unpack('<4I', offset + 8)
            offset += size
        self.exports = {}  # address by name
        self.reexports = {}  # number of the dependency and name there, by name
        if trie[1]:
            self.read_exports(trie[0])

    def add_segment(self, offset):
        name = text(self.cache.data[offset + 8:offset + 24])
        address, size = self.cache.unpack('<2Q', offset + 24)
        if name == '__LINKEDIT':
            return
        self.segments.append(Segment(name, address, size, offset))
        for i in range(self.cache.unpack('<I', offset + 64)[0]):
            section = offset + 72 + 80 * i
            section_address, section_size = self.cache.unpack('<2Q', section + 32)
            flags, = self.cache.unpack('<I', section + 64)
            self.sections.append(Section(text(self.cache.data[section:section + 16]), name, section_address, section_size, flags))

    def uleb(self, offset):
        value = shift = 0
        while True:
            byte = self.cache.data[offset]
            offset += 1
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value, offset

    def read_exports(self, trie):
        nodes = [(0, b'')]
        while nodes:
            node, prefix = nodes.pop()
            size, offset = self.uleb(trie + node)
            children = offset + size
            if size:
                self.read_export(prefix.decode(), offset)
            offset = children + 1
            for _ in range(self.cache.data[children]):
                part = self.cache.raw_string(offset)
                child, offset = self.uleb(offset + len(part) + 1)
                nodes.append((child, prefix + part))

    def read_export(self, name, offset):
        flags, offset = self.uleb(offset)
        value, offset = self.uleb(offset)
        if flags & EXPORT_REEXPORT:
            self.reexports[name] = value, self.cache.string(offset) or name
        else:
            self.exports[name] = value if flags & EXPORT_KIND_MASK == EXPORT_ABSOLUTE else self.address + value

    def find(self, name, seen=None):
        """The address of what the image exports, its own or of a library that it exports as well; None when there is none"""
        if name in self.exports:
            return self.exports[name]
        if name in self.reexports:
            number, there = self.reexports[name]
            return self.cache.image(self.dependencies[number - 1][1]).find(there)
        seen = seen or set()
        seen.add(self.path)
        for command, path in self.dependencies:
            if command == LC_REEXPORT_DYLIB and path not in seen and path in self.cache.addresses:
                address = self.cache.image(path).find(name, seen)
                if address is not None:
                    return address
        return None


class Library:
    """The image as a library of its own, whose segments start at address 0"""

    def __init__(self, image, names):
        self.image = image
        self.cache = image.cache
        self.names = names
        self.data = [bytearray(self.cache.data[self.cache.offset(s.address):self.cache.offset(s.address) + s.size]) for s in image.segments]
        self.places = []  # of the segments
        self.size = 0
        for segment in image.segments:
            self.places.append(self.size)
            self.size += aligned(segment.size)
        self.selectors = {}
        self.added_selectors = bytearray()
        self.rebases = []  # number of the segment and offset in it
        self.binds = []  # number of the dependency, name, number of the segment and offset in it
        self.move_code()
        self.find_selectors()
        self.move_pointers()
        self.leave_objc_cache()

    def segment(self, address):
        """The number of the segment that has the address, None when it is not in this image"""
        for i, segment in enumerate(self.image.segments):
            if segment.address <= address < segment.address + segment.size:
                return i
        return None

    def moved(self, address):
        i = self.segment(address)
        return address - self.image.segments[i].address + self.places[i]

    def place(self, address):
        """Where it is: the data of the segment and the offset in it"""
        i = self.segment(address)
        return self.data[i], address - self.image.segments[i].address

    def read(self, address, form):
        return struct.unpack_from(form, *self.place(address))[0]

    def write(self, address, form, value):
        struct.pack_into(form, *self.place(address), value)

    def move_code(self):
        """The segments moved by whole pages, so that only the ADRP instructions of the code change"""
        for section in self.image.sections:
            if not section.flags & SECTION_HAS_CODE:
                continue
            for address in range(section.address, section.address + section.size - 3, 4):
                word = self.read(address, '<I')
                if word & 0x9f000000 != 0x90000000:
                    continue
                pages = (word >> 5 & 0x7ffff) << 2 | word >> 29 & 3
                pages -= (pages >> 20 & 1) << 21
                target = (address & ~0xfff) + (pages << 12)
                if self.segment(target) is None:
                    if self.cache.contains(target):
                        raise ValueError('%s: 0x%x refers to another image: 0x%x' % (self.image.path, address, target))
                    continue  # is no instruction, but data between them
                pages = (self.moved(target) >> 12) - (self.moved(address) >> 12)
                self.write(address, '<I', word & 0x9f00001f | (pages & 3) << 29 | (pages >> 2 & 0x7ffff) << 5)

    def find_selectors(self):
        for section in self.image.sections:
            if section.name == '__objc_methname':
                data, offset = self.place(section.address)
                names = bytes(data[offset:offset + section.size])
                start = 0
                while start < len(names):
                    end = names.index(0, start)
                    self.selectors[names[start:end]] = self.moved(section.address) + start
                    start = end + 1

    def selector(self, address):
        """Where the image has the name that is at an address of the cache"""
        name = self.cache.raw_string(self.cache.offset(address))
        if name not in self.selectors:
            self.selectors[name] = self.size + len(self.added_selectors)
            self.added_selectors += name + b'\0'
        return self.selectors[name]

    def find_exporter(self, address):
        """The number of the library that the image needs for it, and the name there"""
        for name in self.names.get(address, ()):
            for number, (_, path) in enumerate(self.image.dependencies):
                if path in self.cache.addresses and self.cache.image(path).find(name) == address:
                    return number + 1, name
        return None

    def move_pointers(self):
        sections = sorted((s.address, s.address + s.size, s.name) for s in self.image.sections if s.segment != '__TEXT')
        starts = [start for start, _, _ in sections]
        for i, segment in enumerate(self.image.segments):
            if not self.cache.is_data(segment.address):
                continue
            for address in self.cache.pointers(segment.address, segment.address + segment.size):
                offset = address - segment.address
                target = self.cache.pointer(address)
                if self.segment(target) is not None:
                    self.write(address, '<Q', self.moved(target))
                    self.rebases.append((i, offset))
                    continue
                exporter = self.find_exporter(target)
                if exporter:
                    self.write(address, '<Q', 0)
                    self.binds.append((*exporter, i, offset))
                    continue
                _, end, section = sections[bisect.bisect_right(starts, address) - 1]
                if address >= end or section not in SELECTOR_SECTIONS:
                    raise ValueError('%s: unknown pointer in %s at 0x%x: 0x%x %s' % (self.image.path, section, address, target, self.names.get(target)))
                self.write(address, '<Q', self.selector(target))
                self.rebases.append((i, offset))

    def leave_objc_cache(self):
        """The methods are sorted by the addresses that their names had: the runtime has to do it again"""
        lists = set()
        for section in self.image.sections:
            items = [self.cache.pointer(a) for a in range(section.address, section.address + section.size, 8)] if section.name in (
                '__objc_classlist', '__objc_catlist', '__objc_protolist') else []
            if section.name == '__objc_imageinfo':
                self.write(section.address + 4, '<I', self.read(section.address + 4, '<I') & ~OBJC_OPTIMIZED_BY_CACHE)
            elif section.name == '__objc_classlist':
                for item in items:
                    for cls in (item, self.cache.pointer(item)):  # and its meta class
                        lists.add(self.cache.pointer((self.cache.pointer(cls + 32) & ~7) + 32))
            elif section.name == '__objc_catlist':
                for item in items:
                    lists.update((self.cache.pointer(item + 16), self.cache.pointer(item + 24)))
            elif section.name == '__objc_protolist':
                for item in items:
                    if self.segment(item) is not None:
                        lists.update(self.cache.pointer(item + 24 + 8 * i) for i in range(4))
        for address in lists:
            if address and self.segment(address) is not None:
                self.write(address, '<I', self.read(address, '<I') & ~METHODS_ARE_SORTED)

    def rebase_info(self):
        out = bytearray(b'\x11')  # REBASE_OPCODE_SET_TYPE_IMM pointer
        following = None
        for segment, offset in sorted(self.rebases):
            if following != (segment, offset):
                out += bytes([0x20 | segment]) + to_uleb(offset)  # REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB
            out += b'\x51'  # REBASE_OPCODE_DO_REBASE_IMM_TIMES 1
            following = segment, offset + 8
        return out + b'\0'

    def bind_info(self):
        out = bytearray(b'\x51')  # BIND_OPCODE_SET_TYPE_IMM pointer
        last_number = last_name = following = None
        for number, name, segment, offset in sorted(self.binds):
            if number != last_number:
                out += bytes([0x10 | number]) if number < 16 else b'\x20' + to_uleb(number)  # BIND_OPCODE_SET_DYLIB_ORDINAL_IMM, _ULEB
                last_number = number
            if name != last_name:
                out += b'\x40' + name.encode() + b'\0'  # BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM
                last_name = name
            if following != (segment, offset):
                out += bytes([0x70 | segment]) + to_uleb(offset)  # BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB
            out += b'\x90'  # BIND_OPCODE_DO_BIND
            following = segment, offset + 8
        return out + b'\0'

    def export_info(self):
        exports = {}
        for name, address in self.image.exports.items():
            if self.segment(address) is not None:
                exports[name] = to_uleb(0) + to_uleb(self.moved(address))
        for name, (number, there) in self.image.reexports.items():
            exports[name] = to_uleb(EXPORT_REEXPORT) + to_uleb(number) + (there if there != name else '').encode() + b'\0'
        return make_trie(exports)

    def symbols(self):
        """The table of symbols and their names: those that are exported, and those that others have"""
        table, names = bytearray(), bytearray(b'\0')
        image = self.image
        for i in range(image.first_exported, image.first_exported + image.exported_count):
            name, kind, section, description, value = self.cache.unpack('<IBBHQ', image.symbols + 16 * i)
            in_section = kind & 0xe == 0xe
            table += struct.pack('<IBBHQ', len(names), kind, section, description, self.moved(value) if in_section else value)
            names += self.cache.raw_string(image.strings + name) + b'\0'
        undefined = sorted({(name, number) for number, name, _, _ in self.binds})
        for name, number in undefined:
            table += struct.pack('<IBBHQ', len(names), 1, 0, number << 8, 0)  # N_UNDF | N_EXT
            names += name.encode() + b'\0'
        return table, names, len(undefined)

    def to_bytes(self):
        body = bytearray()
        offsets = []
        for data in self.data:
            offsets.append(len(body))
            body += data + bytes(aligned(len(data)) - len(data))
        table, names, undefined_count = self.symbols()
        link = self.added_selectors + bytes(-len(self.added_selectors) % 8)
        parts = []
        for part in (self.rebase_info(), self.bind_info(), self.export_info(), table, names):
            parts.append((len(body) + len(link), len(part)))
            link += part + bytes(-len(part) % 8)
        rebase, bind, export, symbols, strings = parts

        commands = bytearray()
        count = segment = 0
        for command, raw in self.image.commands:
            if command in DROPPED_COMMANDS:
                continue
            raw = bytearray(raw)
            if command == LC_SEGMENT_64 and text(raw[8:24]) == '__LINKEDIT':
                struct.pack_into('<4Q', raw, 24, self.size, aligned(len(link)), len(body), len(link))
            elif command == LC_SEGMENT_64:
                self.move_segment(raw, segment, offsets[segment])
                segment += 1
            elif command in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                raw[8:48] = struct.pack('<10I', *rebase, *bind, 0, 0, 0, 0, *export)
            elif command == LC_SYMTAB:
                raw[8:24] = struct.pack('<4I', symbols[0], len(table) // 16, *strings)
            elif command == LC_DYSYMTAB:
                exported = self.image.exported_count
                raw[8:80] = struct.pack('<18I', 0, 0, 0, exported, exported, undefined_count, *[0] * 12)
            commands += raw
            count += 1
        header = bytearray(self.cache.data[self.image.offset:self.image.offset + 32])
        struct.pack_into('<3I', header, 16, count, len(commands), self.image.flags & ~MH_DYLIB_IN_CACHE)
        body[:32 + len(commands)] = header + commands
        return body + link

    def move_segment(self, raw, i, offset):
        segment = self.image.segments[i]
        struct.pack_into('<4Q', raw, 24, self.places[i], aligned(segment.size), offset, aligned(segment.size))
        for j in range(struct.unpack_from('<I', raw, 64)[0]):
            section = 72 + 80 * j
            address, = struct.unpack_from('<Q', raw, section + 32)
            struct.pack_into('<Q', raw, section + 32, address - segment.address + self.places[i])
            struct.pack_into('<I', raw, section + 48, offset + address - segment.address)


class Node:

    def __init__(self):
        self.children = {}
        self.edges = []
        self.value = b''
        self.offset = 0
        self.raw = b''


def make_trie(values):
    root = Node()
    for name, value in values.items():
        node = root
        for byte in name.encode():
            node = node.children.setdefault(byte, Node())
        node.value = value
    nodes = []
    rest = [root]
    while rest:  # each node before what is below it, and one edge for bytes without a choice
        node = rest.pop()
        nodes.append(node)
        for byte, child in sorted(node.children.items()):
            label = bytes([byte])
            while not child.value and len(child.children) == 1:
                (byte, child), = child.children.items()
                label += bytes([byte])
            node.edges.append((label, child))
        rest += [child for _, child in reversed(node.edges)]
    moved = True
    while moved:  # the size of a node depends on the offsets of the others
        moved = False
        offset = 0
        for node in nodes:
            moved |= node.offset != offset
            node.offset = offset
            node.raw = to_uleb(len(node.value)) + node.value + bytes([len(node.edges)])
            node.raw += b''.join(label + b'\0' + to_uleb(child.offset) for label, child in node.edges)
            offset += len(node.raw)
    return b''.join(node.raw for node in nodes)


def main(cache_path, directory, *paths):
    cache = Cache(cache_path)
    names = cache.names()
    for path in paths:
        library = Library(cache.image(path), names)
        out = directory + path
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, 'wb') as file:
            file.write(library.to_bytes())
        print('%s: %d pointers of its own, %d of others' % (path, len(library.rebases), len(library.binds)))


if __name__ == '__main__':
    main(*sys.argv[1:])
