package com.github.unidbg.ios.firmware;

import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.ZipArchive;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;

/**
 * A file in which Apple offers a system.
 */
interface SystemPackage {

    static SystemPackage open(Storage storage) throws IOException {
        ZipArchive archive = new ZipArchive(storage);
        return archive.find(Ipsw.MANIFEST) == null ? new UpdatePackage(archive) : new Ipsw(archive);
    }

    String getVersion();

    String getBuild();

    /**
     * Copies what the emulator reads. What an attempt before has left there is used.
     *
     * @param image  a file for what has to be downloaded or unpacked as a whole first. It stays there, as the caller may go on with
     *               it another time.
     * @param action what this is for the user, such as Downloading
     */
    void copy(Path directory, File image, String action) throws IOException;

}
