#!/usr/bin/env python3
"""types.py RUNTIME > types.txt: the types of files that a system declares, out of a runtime of the simulator

RUNTIME is the folder of a runtime of Xcode, .../iOS 26.5.simruntime/Contents/Resources/RuntimeRoot. The declarations are read out of
MobileCoreTypes.bundle and of the bundles inside CoreTypes.bundle, their descriptions out of the English strings.

A line has the columns, separated by tabs,

    identifier, the types it conforms to, description, "wildcard" or nothing, file name extensions, MIME types, model codes of devices,
    ids of Bluetooth products, reference URL

where the lists are separated by spaces, but the model codes by "|". The order of the lines is the one of the declarations, which decides
the preferred type of an extension. The system knows identifiers, extensions and MIME types in lower case only, and it drops the types of
the old Mac OS (com.apple.ostype) and of its pasteboard (com.apple.nspboard-type) on iOS.
"""
import plistlib
import sys
from pathlib import Path


def load(path):
    with open(path, 'rb') as f:
        return plistlib.load(f)


def values(value):
    return [value] if isinstance(value, str) else value or []


def main(root):
    services = Path(root, 'System/Library/CoreServices')
    bundles = [services / 'MobileCoreTypes.bundle']
    bundles += sorted(p.parent for p in services.glob('CoreTypes.bundle/Contents/Library/*.bundle/Info.plist'))
    strings = {}
    declarations = []
    for bundle in bundles:
        for path in bundle.glob('en.lproj/InfoPlist.strings'):
            strings.update(load(path))
        info = load(bundle / 'Info.plist')
        declarations += info.get('UTExportedTypeDeclarations', []) + info.get('UTImportedTypeDeclarations', [])
    seen = set()
    for declaration in declarations:
        identifier = declaration['UTTypeIdentifier'].lower()
        if identifier in seen:
            continue
        seen.add(identifier)
        tags = declaration.get('UTTypeTagSpecification', {})

        def tag(name, separator, change=str):
            return separator.join(dict.fromkeys(change(v) for v in values(tags.get(name))))

        description = declaration.get('UTTypeDescription', '')
        print(identifier,
              ' '.join(v.lower() for v in values(declaration.get('UTTypeConformsTo'))),
              strings.get(description, description),
              'wildcard' if declaration.get('UTTypeIsWildcard') else '',
              tag('public.filename-extension', ' ', str.lower),
              tag('public.mime-type', ' ', str.lower),
              tag('com.apple.device-model-code', '|'),
              tag('public.bluetooth-vendor-product-id', ' '),
              declaration.get('UTTypeReferenceURL', ''), sep='\t')


main(sys.argv[1])
