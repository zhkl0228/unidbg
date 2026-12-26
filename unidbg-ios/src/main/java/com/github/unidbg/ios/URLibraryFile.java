package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Utils;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.utils.ResourceUtils;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.IOUtils;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.nio.ByteBuffer;

public class URLibraryFile implements LibraryFile {

    private final URL url;
    private final String path;
    private final DarwinResolver resolver;

    public URLibraryFile(URL url, String path, DarwinResolver resolver) {
        this.url = url;
        this.path = path;
        this.resolver = resolver;
    }

    @Override
    public String getName() {
        return FilenameUtils.getName(path);
    }

    @Override
    public String getMapRegionName() {
        return getPath();
    }

    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String dylibName) {
        if (resolver == null) {
            return null;
        }
        return resolver.resolveLibrary(emulator, dylibName.replace("@loader_path", FilenameUtils.getFullPathNoEndSeparator(path)));
    }

    @Override
    public ByteBuffer mapBuffer() throws IOException {
        File file = ResourceUtils.toFile(url);
        return file == null ? ByteBuffer.wrap(IOUtils.toByteArray(url)) : Utils.mapBuffer(file);
    }

    @Override
    public long getFileSize() {
        File file = ResourceUtils.toFile(url);
        if (file != null) {
            return file.length();
        }
        try {
            return IOUtils.toByteArray(url).length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String getPath() {
        return path;
    }

}
