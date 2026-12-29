package com.github.unidbg.ios.firmware;

import com.dd.plist.NSDictionary;
import com.github.unidbg.firmware.Progress;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.StorageStream;
import com.github.unidbg.firmware.ZipArchive;
import org.apache.commons.codec.binary.Hex;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.CheckedInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import java.util.zip.ZipException;

/**
 * The update to a system as a device downloads it: a ZIP file with all files of the system. They are not encrypted, other than
 * the image in an IPSW before iOS 10.
 */
final class UpdatePackage implements SystemPackage {

    private static final String FILES = "AssetData/payload/replace/"; // of iOS 7
    private static final String PAYLOAD = "AssetData/payloadv2/payload"; // of iOS 8 and 9, with all files in one
    private static final String LINKS = "AssetData/payloadv2/links.txt";

    private static final int KIND_FILE = 0x1001, KIND_DIRECTORY = 0x1002, KIND_LINK = 0x1003;
    private static final int HEADER_SIZE = 30;

    private static final int BLOCK_SIZE = 1 << 16;

    private final ZipArchive archive;
    private final NSDictionary properties;
    private final Selection selection = new Selection();

    UpdatePackage(ZipArchive archive) throws IOException {
        this.archive = archive;
        this.properties = (NSDictionary) PropertyList.parse(archive.read("Info.plist")).get("MobileAssetProperties");
        selection.add("usr/share/icu", "var/db/icu"); // where ICU looks before iOS 10: that is a link on a device
    }

    @Override
    public String getVersion() {
        return properties.get("OSVersion").toString();
    }

    @Override
    public String getBuild() {
        return properties.get("Build").toString();
    }

    @Override
    public void copy(Path directory, File image, String action) throws IOException {
        ZipArchive.Entry payload = archive.find(PAYLOAD);
        if (payload == null) {
            copyFiles(directory, action);
            return;
        }
        try (Storage content = archive.openLocally(payload, image)) {
            content.prepare(payload.size);
            check(content, payload);
            unpack(content, directory);
        } catch (ZipException e) {
            ZipArchive.deleteLocal(image);
            throw e;
        }
    }

    /**
     * Nothing within the payload has a checksum.
     */
    private static void check(Storage content, ZipArchive.Entry entry) throws IOException {
        StorageStream stream = new StorageStream(content);
        CRC32 checksum = new CRC32();
        byte[] block = new byte[BLOCK_SIZE];
        for (int count = stream.read(block); count != -1; count = stream.read(block)) {
            checksum.update(block, 0, count);
        }
        entry.check(checksum.getValue());
    }

    private List<Path> getTargets(Path directory, String file) {
        List<Path> targets = new ArrayList<>();
        selection.getTargets(file).forEach(target -> targets.add(directory.resolve(target)));
        return targets;
    }

    private static boolean isComplete(List<Path> files, long size) throws IOException {
        for (Path file : files) {
            if (!Files.exists(file) || Files.size(file) != size) {
                return false;
            }
        }
        return true;
    }

    private static void write(InputStream content, long size, List<Path> targets, Runnable listener) throws IOException {
        Path first = targets.get(0);
        Files.createDirectories(first.getParent());
        try (OutputStream out = Files.newOutputStream(first)) {
            byte[] block = new byte[BLOCK_SIZE];
            for (long rest = size; rest > 0; ) {
                int count = content.read(block, 0, (int) Math.min(block.length, rest));
                if (count == -1) {
                    throw new EOFException(rest + " of " + size + " bytes are missing for " + first);
                }
                out.write(block, 0, count);
                rest -= count;
                listener.run();
            }
        }
        for (Path target : targets.subList(1, targets.size())) {
            Files.createDirectories(target.getParent());
            Files.copy(first, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Each of the files is one of the ZIP file, so only these are downloaded.
     */
    private void copyFiles(Path directory, String action) throws IOException {
        Map<ZipArchive.Entry, List<Path>> files = new HashMap<>();
        for (ZipArchive.Entry entry : archive.getEntries()) {
            if (entry.name.startsWith(FILES) && !entry.name.endsWith("/")) {
                List<Path> targets = getTargets(directory, entry.name.substring(FILES.length()));
                if (!isComplete(targets, entry.size)) {
                    files.put(entry, targets);
                }
            }
        }
        List<ZipArchive.Entry> entries = new ArrayList<>(files.keySet());
        entries.sort(Comparator.comparingLong(entry -> entry.offset));
        Progress progress = new Progress(action, entries.stream().mapToLong(entry -> entry.packedSize).sum());
        long done = 0;
        for (ZipArchive.Entry entry : entries) {
            StorageStream packed = new StorageStream(archive.open(entry));
            long start = done;
            Inflater inflater = new Inflater(true);
            try (CheckedInputStream in = new CheckedInputStream(entry.isDeflated() ? new InflaterInputStream(packed, inflater, BLOCK_SIZE) : packed, new CRC32())) {
                write(in, entry.size, files.get(entry), () -> progress.show(start + packed.getPosition()));
                entry.check(in.getChecksum().getValue());
            } finally {
                inflater.end();
            }
            done += entry.packedSize;
        }
        progress.finish(entries.size() + " files with " + Progress.toMegabytes(entries.stream().mapToLong(entry -> entry.size).sum()) + " are unpacked");
    }

    private void unpack(Storage payload, Path directory) throws IOException {
        Map<String, List<String>> links = readLinks();
        StorageStream stream = new StorageStream(payload);
        Progress progress = new Progress("Unpacking", payload.getLength());
        int count = 0;
        long total = 0;
        DataInputStream in = new DataInputStream(new PayloadStream(stream));
        for (byte[] header = new byte[HEADER_SIZE]; PayloadStream.readHeader(in, header); ) {
            ByteBuffer fields = ByteBuffer.wrap(header);
            int kind = fields.getShort(0) & 0xffff;
            long size = fields.getLong(2);
            byte[] bytes = new byte[fields.getShort(22) & 0xffff];
            in.readFully(bytes);
            String name = new String(bytes, StandardCharsets.UTF_8);
            List<Path> targets = new ArrayList<>();
            switch (kind) {
                case KIND_FILE:
                    targets.addAll(getTargets(directory, name));
                    for (String link : links.getOrDefault(name, Collections.emptyList())) {
                        targets.addAll(getTargets(directory, link));
                    }
                    break;
                case KIND_DIRECTORY:
                case KIND_LINK: // to a library, which is in the cache, or one of those that Selection knows
                    break;
                default:
                    throw new IOException("Unknown kind of the file " + name + " in the payload: " + Hex.encodeHexString(header));
            }
            if (isComplete(targets, size)) {
                skip(in, size);
            } else {
                write(in, size, targets, () -> progress.show(stream.getPosition()));
                count++;
                total += size;
            }
            progress.show(stream.getPosition());
        }
        progress.finish(count + " files with " + Progress.toMegabytes(total) + " are unpacked");
    }

    private static void skip(InputStream in, long size) throws IOException {
        for (long rest = size; rest > 0; ) {
            long count = in.skip(rest);
            if (count == 0) {
                throw new EOFException(rest + " of " + size + " bytes are missing");
            }
            rest -= count;
        }
    }

    /**
     * The payload has a file with several names only once, for the name with = in the list. The names behind it have a +.
     */
    private Map<String, List<String>> readLinks() throws IOException {
        Map<String, List<String>> links = new HashMap<>();
        List<String> names = Collections.emptyList();
        for (String line : new String(archive.read(LINKS), StandardCharsets.UTF_8).split("\n")) {
            String name = line.substring(1);
            switch (line.charAt(0)) {
                case '=':
                    names = links.computeIfAbsent(name, key -> new ArrayList<>());
                    break;
                case '+':
                    names.add(name);
                    break;
                default:
                    throw new IOException("Unknown line in " + LINKS + ": " + line);
            }
        }
        return links;
    }

}
