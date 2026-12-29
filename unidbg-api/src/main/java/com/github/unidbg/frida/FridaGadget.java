package com.github.unidbg.frida;

import com.github.unidbg.firmware.DownloadedStorage;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.StorageStream;
import com.github.unidbg.firmware.UnpackedDirectory;
import org.tukaani.xz.XZInputStream;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/**
 * The gadget of <a href="https://frida.re/docs/gadget/">Frida</a>, a library that runs scripts in the process that loads it, as its
 * project releases it for each platform. It is downloaded when it is needed first, and stays in <code>~/.unidbg/frida</code>.
 */
public enum FridaGadget {

    ANDROID_ARM64("android-arm64.so", "libfrida-gadget.so"),
    IOS("ios-universal.dylib", "FridaGadget.dylib"),
    MACOS("macos-universal.dylib", "FridaGadget.dylib");

    private final String platform;
    private final String name;

    FridaGadget(String platform, String name) {
        this.platform = platform;
        this.name = name;
    }

    /**
     * @param version such as 17.32.3
     */
    File getFile(String version) {
        String release = "frida-gadget-" + version + "-" + platform;
        UnpackedDirectory directory = new UnpackedDirectory("frida/" + release, release, name, (storage, target, image, action) -> unpack(storage, target, image));
        return new File(directory.download("https://github.com/frida/frida/releases/download/" + version + "/" + release + ".xz"), name);
    }

    private void unpack(Storage storage, Path directory, File image) throws IOException {
        Files.createDirectories(directory);
        try (Storage local = new DownloadedStorage(storage, image)) {
            local.prepare(local.getLength());
            try (InputStream in = new XZInputStream(new StorageStream(local))) {
                Files.copy(in, directory.resolve(name), StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }

}
