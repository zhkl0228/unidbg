#!/usr/bin/env python3
"""Compares what the libraries of Swift here export with those that the SDK of Xcode lists.

Usage: exports.py [name of a library]
Without a name it counts the symbols that each library misses; with one, such as libswiftDispatch or CryptoKit, it lists them.
"""
import json
import pathlib
import re
import subprocess
import sys

RESOURCES = pathlib.Path(__file__).resolve().parents[3] / 'resources/ios/override'
LIBRARIES = 'usr/lib/swift'
FRAMEWORKS = 'System/Library/Frameworks'


def run(*command, text=None):
    return subprocess.run(command, input=text, capture_output=True, text=True, check=True).stdout


def exported(library):
    info = run('xcrun', 'dyld_info', '-arch', 'arm64', '-exports', '-linked_dylibs', str(library))
    symbols = set(re.findall(r'^\s+0x[0-9A-F]+\s+(\S+)', info, re.M))
    for name in re.findall(r'^\s+re-export\s+/usr/lib/swift/(\S+)', info, re.M):
        symbols |= exported(RESOURCES / LIBRARIES / name)
    return symbols


def listed(stub):
    text = stub.read_text()
    symbols = set()
    if text.startswith('{'):
        for section in json.loads(text)['main_library'].get('exported_symbols', []):
            for kind in ('text', 'data'):
                for names in ('global', 'weak'):
                    symbols.update(section.get(kind, {}).get(names, []))
    else:
        for names in re.findall(r'(?:weak-)?symbols:\s+\[(.*?)]', text.split('\n--- ')[0], re.S):
            symbols.update(a or b for a, b in re.findall(r"'([^']+)'|([\w$.]+)", names))
    return {symbol for symbol in symbols if not symbol.startswith('$ld$')}


sdk = pathlib.Path(run('xcrun', '-sdk', 'iphoneos', '--show-sdk-path').strip())
pairs = {path.stem: (path, RESOURCES / LIBRARIES / f'{path.stem}.dylib') for path in sorted((sdk / LIBRARIES).glob('*.tbd'))}
for folder in sorted((RESOURCES / FRAMEWORKS).iterdir()):
    pairs[folder.stem] = (sdk / FRAMEWORKS / folder.name / f'{folder.stem}.tbd', folder / folder.stem)

if len(sys.argv) > 1:
    stub, library = pairs[sys.argv[1]]
    missing = sorted(listed(stub) - exported(library))
    print(run('xcrun', 'swift-demangle', '-compact', text='\n'.join(missing)), end='')
else:
    for name, (stub, library) in pairs.items():
        symbols = listed(stub)
        if library.exists():
            print(f'{name}: misses {len(symbols - exported(library))} of {len(symbols)}')
        else:
            print(f'{name}: not here, {len(symbols)} symbols')
