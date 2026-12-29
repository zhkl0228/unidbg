package com.github.unidbg.art;

import com.github.unidbg.firmware.MemoryStorage;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.ZipArchive;
import org.apache.commons.codec.binary.Hex;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * A module of the system (APEX), which a device mounts below /apex: a ZIP file with an image of its files. In an image of the system
 * most of them are in another one, which is packed.
 */
final class SystemModule {

    private static final String PACKED = "original_apex";
    private static final int NAME_TAG = 0x0a; // field 1 of the manifest, which has a length before it

    private final String name;
    private final Ext4Volume files;

    SystemModule(Storage storage) throws IOException {
        ZipArchive archive = new ZipArchive(storage);
        if (archive.find(PACKED) != null) {
            archive = new ZipArchive(new MemoryStorage(archive.read(PACKED)));
        }
        byte[] manifest = archive.read("apex_manifest.pb");
        if (manifest[0] != NAME_TAG) {
            throw new IOException("No name in the manifest of " + storage + ": " + Hex.encodeHexString(manifest));
        }
        this.name = new String(manifest, 2, manifest[1], StandardCharsets.UTF_8);
        this.files = new Ext4Volume(archive.open(archive.find("apex_payload.img")));
    }

    /**
     * @return the name of its directory, such as com.android.art
     */
    String getName() {
        return name;
    }

    Ext4Volume getFiles() {
        return files;
    }

}
