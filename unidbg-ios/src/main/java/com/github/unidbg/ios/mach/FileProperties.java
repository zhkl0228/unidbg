package com.github.unidbg.ios.mach;

import com.github.unidbg.file.ios.DarwinVolume;

import java.io.File;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.ToIntFunction;

/**
 * What NSURL asks lsd for: the type of a file, and its name and type in words. iOS 7.1.2 has the same from
 * src/main/native/ios/Frameworks/MobileCoreServices/properties.m.
 */
final class FileProperties {

    private static final String TYPE = "NSURLTypeIdentifierKey";
    static final String CONTENT_TYPE = "NSURLContentTypeKey"; // since iOS 14, a UTType
    private static final String TYPE_IN_WORDS = "NSURLLocalizedTypeDescriptionKey";
    private static final String NAME_IN_WORDS = "NSURLLocalizedNameKey";
    private static final String DISTINCT_NAME = "_NSURLDistinctLocalizedNameKey"; // which the name in words is made of up to iOS 10
    private static final String NAME_OF_VOLUME = "NSURLVolumeLocalizedNameKey";
    private static final String IS_PACKAGE = "NSURLIsPackageKey";
    private static final String IS_APPLICATION = "_NSURLIsApplicationKey";

    static final Set<String> KEYS = new HashSet<>(Arrays.asList(TYPE, CONTENT_TYPE, TYPE_IN_WORDS, NAME_IN_WORDS, DISTINCT_NAME, NAME_OF_VOLUME, IS_PACKAGE, IS_APPLICATION));

    private static final String APPLICATION = "com.apple.application";
    private static final String PACKAGE = "com.apple.package";
    private static final String DIRECTORY = "public.directory";
    private static final String FOLDER = "public.folder";
    private static final String DATA = "public.data";
    private static final String EXECUTABLE = "public.unix-executable";
    private static final String VOLUME = "public.volume";
    private static final String SYMBOLIC_LINK = "public.symlink";

    private static final int S_IFMT = 0xf000;
    private static final int S_IFDIR = 0x4000;
    private static final int S_IFREG = 0x8000;
    private static final int EXECUTE = 0x49; // by anyone

    private static final Map<Integer, String> SPECIAL_TYPES = new HashMap<>(); // of what is neither a file nor a folder

    static {
        SPECIAL_TYPES.put(0x1000, "public.named-pipe");
        SPECIAL_TYPES.put(0x2000, "public.character-special");
        SPECIAL_TYPES.put(0x6000, "public.block-special");
        SPECIAL_TYPES.put(0xa000, SYMBOLIC_LINK);
        SPECIAL_TYPES.put(0xc000, "public.socket");
    }

    private final FileTypes types;
    private final String path;
    private final DarwinVolume volume; // which is mounted there, or null
    private final String name;
    private final int mode;
    private final String type;

    /**
     * @param modes see {@link TypeService#TypeService}
     */
    FileProperties(FileTypes types, String path, ToIntFunction<String> modes) {
        this.types = types;
        this.path = path;
        this.volume = DarwinVolume.getMounted(path);
        this.name = new File(path).getName();
        this.mode = modes.applyAsInt(path);
        this.type = findType();
    }

    /**
     * @param key one of the {@link #KEYS}
     */
    Object get(String key) {
        switch (key) {
            case TYPE:
            case CONTENT_TYPE:
                return type;
            case TYPE_IN_WORDS:
                return getTypeInWords();
            case NAME_IN_WORDS:
            case DISTINCT_NAME:
                return getNameInWords();
            case NAME_OF_VOLUME:
                return DarwinVolume.of(path).getVolumeName();
            case IS_PACKAGE: // which a file is not, whatever its extension says
                return isDirectory() && types.conforms(type, PACKAGE);
            case IS_APPLICATION:
                return types.conforms(type, APPLICATION);
            default:
                throw new IllegalArgumentException(key);
        }
    }

    private boolean isDirectory() {
        return (mode & S_IFMT) == S_IFDIR;
    }

    /**
     * @return the name of the file, without the extension of an application
     */
    private String getNameInWords() {
        if (volume != null) {
            return volume.getVolumeName();
        }
        return types.conforms(type, APPLICATION) ? name.substring(0, name.lastIndexOf('.')) : name.replace(':', '/');
    }

    private String findType() {
        if (volume != null) {
            return VOLUME;
        }
        String extension = getExtension();
        if (isDirectory()) {
            List<FileTypes.Type> found = extension == null ? Collections.emptyList() : types.find(FileTypes.EXTENSION, extension, DIRECTORY);
            return found.isEmpty() ? FOLDER : found.get(0).getIdentifier();
        }
        if ((mode & S_IFMT) != S_IFREG) {
            return SPECIAL_TYPES.get(mode & S_IFMT);
        }
        if (extension == null) {
            return (mode & EXECUTE) == 0 ? DATA : EXECUTABLE;
        }
        List<FileTypes.Type> found = types.find(FileTypes.EXTENSION, extension, DATA);
        return found.isEmpty() ? FileTypes.createDynamic(FileTypes.EXTENSION, extension, DATA) : found.get(0).getIdentifier();
    }

    /**
     * @return null without one, which a name that only starts with a dot does not have either
     */
    private String getExtension() {
        int dot = name.lastIndexOf('.');
        return dot <= 0 || dot == name.length() - 1 || name.indexOf(' ', dot) > 0 ? null : name.substring(dot + 1);
    }

    /**
     * @return the words of the type but for a few
     */
    private String getTypeInWords() {
        if (volume != null) {
            return "Volume";
        }
        if (type.equals(SYMBOLIC_LINK)) {
            return "Alias";
        }
        if (types.conforms(type, APPLICATION)) {
            return "Application";
        }
        if (isDirectory() && !types.conforms(type, PACKAGE)) {
            return "Folder";
        }
        if (types.conforms(type, EXECUTABLE)) {
            return "Unix Executable File";
        }
        return type.equals(DATA) || FileTypes.isDynamic(type) ? "Document" : types.getDescription(type);
    }

}
