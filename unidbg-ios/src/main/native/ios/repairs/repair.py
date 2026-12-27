#!/usr/bin/env python3
"""repair.py LIBRARY OBJECT: writes the code of an assembled object over that of the arm64 part of a library, address for address."""
import struct
import sys

ARM64 = 0x100000c


def arm64_part(library):
    if library[:4] == bytes.fromhex('cffaedfe'):  # it has only this part
        return 0
    for i in range(struct.unpack_from('>I', library, 4)[0]):
        cpu, _, offset, _, _ = struct.unpack_from('>5I', library, 8 + 20 * i)
        if cpu == ARM64:
            return offset


def code(macho):
    """The address of __text, what it holds, and how many of its addresses are left to the linker."""
    count, position = struct.unpack_from('<I', macho, 16)[0], 32
    for _ in range(count):
        command, size = struct.unpack_from('<2I', macho, position)
        if command == 0x19:  # LC_SEGMENT_64
            for section in range(position + 72, position + size, 80):
                if macho[section:section + 16].rstrip(b'\0') == b'__text':
                    address, length, offset, _, _, relocations = struct.unpack_from('<2Q4I', macho, section + 32)
                    return address, macho[offset:offset + length], relocations
        position += size


path, repairs = sys.argv[1], open(sys.argv[2], 'rb').read()
data = bytearray(open(path, 'rb').read())
part = arm64_part(data)
_, new, relocations = code(repairs)
assert not relocations
changed = 0
for address in range(0, len(new), 4):
    word = new[address:address + 4]
    if word != bytes(4) and word != data[part + address:part + address + 4]:  # the first segment is mapped from the start
        data[part + address:part + address + 4] = word
        changed += 1
open(path, 'wb').write(data)
print(path, changed, 'instructions changed')
