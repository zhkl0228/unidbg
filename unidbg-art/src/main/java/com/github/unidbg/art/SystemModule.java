package com.github.unidbg.art;

import com.github.unidbg.firmware.MemoryStorage;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.ZipArchive;

import java.io.IOException;

/**
 * A module of the system (APEX), which a device mounts below /apex: a ZIP file with an image of its files. In an image of the system
 * most of them are in another one, which is packed.
 */
final class SystemModule {

    private static final String PACKED = "original_apex";

    private final String name;
    private final Ext4Volume files;

    SystemModule(Storage storage) throws IOException {
        ZipArchive archive = new ZipArchive(storage);
        if (archive.find(PACKED) != null) {
            archive = new ZipArchive(new MemoryStorage(archive.read(PACKED)));
        }
        this.name = new ProtoMessage(archive.read("apex_manifest.pb")).getString(1);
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
