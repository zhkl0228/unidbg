package com.github.unidbg.ios.mach;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import com.dd.plist.NSObject;
import com.dd.plist.PropertyListParser;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * The types of files that the system and the app declare, as Launch Services has them in its database. What iOS 7.1.2 does not
 * have is in src/main/native/ios/Frameworks/MobileCoreServices/types.m.
 */
final class FileTypes {

    static final String EXTENSION = "public.filename-extension";
    private static final Set<String> TAG_CLASSES = new LinkedHashSet<>(Arrays.asList(EXTENSION, "public.mime-type", "com.apple.device-model-code"));

    private static final int ACTIVE = 1; // the one that counts of those that declare the same type
    private static final int PUBLIC = 2;
    private static final int EXPORTED = 0x10; // these two are only in the records since iOS 14
    private static final int OF_SYSTEM = 0x20;
    private static final int HAS_VERSION = 0x100;
    private static final int WILDCARD = 0x200;

    static final class Type {

        private final String bundle;
        private final boolean ofSystem;
        private final boolean exported;
        private final NSDictionary declaration;
        private final int flags;
        private final Map<String, List<String>> tags = new LinkedHashMap<>();

        private Type(String bundle, boolean ofSystem, boolean exported, NSDictionary declaration) {
            this.bundle = bundle;
            this.ofSystem = ofSystem;
            this.exported = exported;
            this.declaration = declaration;
            NSNumber wildcard = (NSNumber) declaration.get("UTTypeIsWildcard");
            flags = ACTIVE | (getIdentifier().startsWith("public.") ? PUBLIC : 0) | (getVersion() == null ? 0 : HAS_VERSION) |
                    (wildcard != null && wildcard.boolValue() ? WILDCARD : 0);
            NSDictionary specification = (NSDictionary) declaration.get("UTTypeTagSpecification");
            for (String tagClass : specification == null ? Collections.<String>emptySet() : specification.keySet()) {
                if (TAG_CLASSES.contains(tagClass)) {
                    tags.put(tagClass, normalize(tagClass, getList(specification, tagClass)));
                }
            }
        }

        String getIdentifier() {
            return getString("UTTypeIdentifier").toLowerCase(Locale.ENGLISH);
        }

        private String getString(String key) {
            NSObject value = declaration.get(key);
            return value == null ? null : value.toString();
        }

        String getDescription() {
            return getString("UTTypeDescription");
        }

        String getReference() {
            return getString("UTTypeReferenceURL");
        }

        Object getVersion() {
            NSObject version = declaration.get("UTTypeVersion");
            return version == null ? null : version.toJavaObject();
        }

        /**
         * @return those types of which this one is a kind
         */
        List<String> getParents() {
            List<String> parents = new ArrayList<>();
            for (String parent : getList(declaration, "UTTypeConformsTo")) {
                parents.add(parent.toLowerCase(Locale.ENGLISH));
            }
            return parents;
        }

        List<String> getIcons() {
            return getList(declaration, declaration.containsKey("UTTypeIconFiles") ? "UTTypeIconFiles" : "UTTypeIconFile");
        }

        String getBundle() {
            return bundle;
        }

        int getFlags() {
            return flags;
        }

        int getRecordFlags() {
            return flags | (exported ? EXPORTED : 0) | (ofSystem ? OF_SYSTEM : 0);
        }

        Map<String, List<String>> getTags() {
            return tags;
        }

        private boolean isPublic() {
            return (flags & PUBLIC) != 0;
        }

    }

    private final Map<String, Type> types = new LinkedHashMap<>(); // the preferred ones first

    /**
     * @param system the bundle that declares the types of the system
     * @param app    that of the program, or null
     * @param infos  gives the content of the Info.plist of a bundle
     */
    FileTypes(String system, String app, Function<String, byte[]> infos) {
        addTypes(system, true, infos.apply(system));
        if (app != null) {
            addTypes(app, false, infos.apply(app));
        }
    }

    private void addTypes(String bundle, boolean ofSystem, byte[] content) {
        NSDictionary info;
        try {
            info = (NSDictionary) PropertyListParser.parse(content);
        } catch (Exception e) {
            throw new IllegalStateException(bundle, e);
        }
        List<Type> declared = new ArrayList<>();
        addTypes(declared, bundle, ofSystem, true, (NSArray) info.get("UTExportedTypeDeclarations"));
        addTypes(declared, bundle, ofSystem, false, (NSArray) info.get("UTImportedTypeDeclarations"));
        declared.sort(Comparator.comparing((Type type) -> !type.exported).thenComparing(type -> !type.isPublic()));
        for (Type type : declared) {
            types.putIfAbsent(type.getIdentifier(), type);
        }
    }

    private static void addTypes(List<Type> types, String bundle, boolean ofSystem, boolean exported, NSArray declarations) {
        if (declarations != null) {
            for (NSObject declaration : declarations.getArray()) {
                types.add(new Type(bundle, ofSystem, exported, (NSDictionary) declaration));
            }
        }
    }

    /**
     * @param key of one string, or of several
     */
    private static List<String> getList(NSDictionary dictionary, String key) {
        NSObject value = dictionary.get(key);
        List<String> list = new ArrayList<>();
        if (value instanceof NSArray) {
            for (NSObject element : ((NSArray) value).getArray()) {
                list.add(element.toString());
            }
        } else if (value != null) {
            list.add(value.toString());
        }
        return list;
    }

    private static List<String> normalize(String tagClass, List<String> tags) {
        List<String> normalized = new ArrayList<>();
        for (String tag : tags) {
            normalized.add(normalize(tagClass, tag));
        }
        return normalized;
    }

    /**
     * Extensions and MIME types are the same in upper and lower case.
     */
    private static String normalize(String tagClass, String tag) {
        return "com.apple.device-model-code".equals(tagClass) ? tag : tag.toLowerCase(Locale.ENGLISH);
    }

    /**
     * @return null when nobody declares it
     */
    Type get(String identifier) {
        return types.get(identifier.toLowerCase(Locale.ENGLISH));
    }

    /**
     * @param parent what the types have to be a kind of, or null
     * @return those with the tag, the preferred one first
     */
    List<Type> find(String tagClass, String tag, String parent) {
        List<Type> found = new ArrayList<>();
        for (Type type : types.values()) {
            List<String> tags = type.tags.get(tagClass);
            if (tags != null && tags.contains(normalize(tagClass, tag)) && (parent == null || conforms(type.getIdentifier(), parent))) {
                found.add(type);
            }
        }
        return found;
    }

    /**
     * @return the words for a type, or for what it is a kind of when it does not have any
     */
    String getDescription(String identifier) {
        for (String type : getPedigree(identifier)) {
            String description = types.containsKey(type) ? types.get(type).getDescription() : null;
            if (description != null) {
                return description;
            }
        }
        return null;
    }

    boolean conforms(String identifier, String to) {
        return getPedigree(identifier).contains(to.toLowerCase(Locale.ENGLISH));
    }

    /**
     * @return the type itself, and all that it is a kind of
     */
    Set<String> getPedigree(String identifier) {
        Set<String> pedigree = new LinkedHashSet<>();
        addPedigree(isDynamic(identifier) ? identifier : identifier.toLowerCase(Locale.ENGLISH), pedigree);
        return pedigree;
    }

    private void addPedigree(String identifier, Set<String> pedigree) {
        if (pedigree.add(identifier)) {
            getParents(identifier).forEach(parent -> addPedigree(parent, pedigree));
        }
    }

    List<String> getParents(String identifier) {
        Type type = get(identifier);
        return isDynamic(identifier) ? getDynamicParents(identifier) : type == null ? Collections.emptyList() : type.getParents();
    }

    List<String> getChildren(String identifier) {
        List<String> children = new ArrayList<>();
        for (Type type : types.values()) {
            if (type.getParents().contains(identifier)) {
                children.add(type.getIdentifier());
            }
        }
        return children;
    }

    // The name of a dynamic type has what is known of it: "?0=6:1=xyz" is a type that conforms to public.data and has the
    // extension xyz. The names that are often used have a number, which is their place in the list.

    private static final String DYNAMIC = "dyn.a";
    private static final String DIGITS = "abcdefghkmnpqrstuvwxyz0123456789";
    private static final List<String> NAMES = Arrays.asList("UTTypeConformsTo", EXTENSION, "com.apple.ostype", "public.mime-type",
            "com.apple.nspboard-type", "public.url-scheme", "public.data", "public.text", "public.plain-text", "public.utf16-plain-text",
            "com.apple.traditional-mac-plain-text", "public.image", "public.video", "public.audio", "public.directory", "public.folder");

    static boolean isDynamic(String identifier) {
        return identifier.startsWith(DYNAMIC);
    }

    /**
     * @param parent what the type is a kind of, or null
     * @return the name of the type that nobody declares
     */
    static String createDynamic(String tagClass, String tag, String parent) {
        String text = (parent == null ? "" : "?0=" + encodeName(parent.toLowerCase(Locale.ENGLISH)) + ":") + encodeName(tagClass) + "=" +
                escape(normalize(tagClass, tag));
        StringBuilder identifier = new StringBuilder(DYNAMIC);
        int value = 0, bits = 0;
        for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
            value = value << 8 | b & 0xff;
            for (bits += 8; bits >= 5; bits -= 5) {
                identifier.append(DIGITS.charAt(value >> bits - 5 & 0x1f));
            }
        }
        if (bits > 0) {
            identifier.append(DIGITS.charAt(value << 5 - bits & 0x1f));
        }
        return identifier.toString();
    }

    private static String encodeName(String name) {
        int number = NAMES.indexOf(name);
        return number > 0 ? Integer.toHexString(number).toUpperCase(Locale.ENGLISH) : escape(name);
    }

    private static String escape(String text) {
        StringBuilder escaped = new StringBuilder();
        for (char c : text.toCharArray()) {
            escaped.append(":=,\\".indexOf(c) < 0 ? "" : "\\").append(c);
        }
        return escaped.toString();
    }

    private static List<String> getDynamicParents(String identifier) {
        byte[] text = new byte[(identifier.length() - DYNAMIC.length()) * 5 / 8];
        int value = 0, bits = 0, length = 0;
        for (char c : identifier.substring(DYNAMIC.length()).toCharArray()) {
            value = value << 5 | DIGITS.indexOf(c);
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                text[length++] = (byte) (value >> bits);
            }
        }
        String facts = new String(text, StandardCharsets.UTF_8);
        List<String> parents = new ArrayList<>();
        if (facts.startsWith("?0=")) { // has the parents, and the tags without it
            for (String name : facts.substring(3, facts.indexOf(':')).split(",")) {
                parents.add(name.length() == 1 ? NAMES.get(Integer.parseInt(name, 16)) : name);
            }
        }
        return parents;
    }

}
