package com.github.unidbg.linux.android.dvm.apk;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * The resource tables of an app, <code>resources.arsc</code> of its APK and of the splits. The names in here are those of
 * <code>ResourceTypes.h</code> of Android.
 */
public final class ApkResources {

    private static final Logger log = LoggerFactory.getLogger(ApkResources.class);

    private static final int RES_STRING_POOL_TYPE = 0x1, RES_TABLE_TYPE = 0x2;
    private static final int RES_TABLE_PACKAGE_TYPE = 0x200, RES_TABLE_TYPE_TYPE = 0x201, RES_TABLE_TYPE_SPEC_TYPE = 0x202;

    /**
     * What {@link Value#type} can be.
     */
    public static final int TYPE_NULL = 0x0, TYPE_REFERENCE = 0x1, TYPE_STRING = 0x3, TYPE_FLOAT = 0x4,
            TYPE_FIRST_INT = 0x10, TYPE_INT_HEX = 0x11, TYPE_INT_BOOLEAN = 0x12, TYPE_FIRST_COLOR = 0x1c, TYPE_LAST_INT = 0x1f;

    private static final int APP_PACKAGE = 0x7f;

    private final List<Package> packages = new ArrayList<>();
    private final Locale locale;
    private final int sdk;

    /**
     * @param locale that of the phone, which chooses among the values of a resource
     */
    public ApkResources(List<Apk> apks, Locale locale, int sdk) {
        this.locale = locale;
        this.sdk = sdk;
        for (Apk apk : apks) {
            byte[] data = apk.getFileData("resources.arsc");
            if (data != null) {
                parse(apk, ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN));
            }
        }
    }

    /**
     * @return the chunks from there to the end of the buffer
     */
    private static List<ByteBuffer> getChunks(ByteBuffer buffer, int offset) {
        List<ByteBuffer> chunks = new ArrayList<>();
        while (offset < buffer.limit()) {
            ByteBuffer chunk = slice(buffer, offset, buffer.getInt(offset + 4));
            chunks.add(chunk);
            offset += chunk.limit();
        }
        return chunks;
    }

    private static ByteBuffer slice(ByteBuffer buffer, int offset, int size) {
        ByteBuffer slice = buffer.duplicate();
        slice.position(offset);
        slice.limit(offset + size);
        return slice.slice().order(ByteOrder.LITTLE_ENDIAN);
    }

    private static int getUnsignedShort(ByteBuffer buffer, int offset) {
        return buffer.getShort(offset) & 0xffff;
    }

    private void parse(Apk apk, ByteBuffer table) {
        if (getUnsignedShort(table, 0) != RES_TABLE_TYPE) {
            throw new IllegalStateException(apk + ": resources.arsc begins with 0x" + Integer.toHexString(table.getInt(0)));
        }
        StringPool strings = null;
        for (ByteBuffer chunk : getChunks(table, getUnsignedShort(table, 2))) {
            int type = getUnsignedShort(chunk, 0);
            switch (type) {
                case RES_STRING_POOL_TYPE:
                    strings = new StringPool(chunk);
                    break;
                case RES_TABLE_PACKAGE_TYPE:
                    packages.add(new Package(apk, chunk, strings));
                    break;
                default:
                    throw new IllegalStateException(apk + ": chunk 0x" + Integer.toHexString(type) + " of resources.arsc");
            }
        }
    }

    private static final class StringPool {

        private static final int UTF8_FLAG = 0x100;

        private final ByteBuffer pool;
        private final int styleCount;
        private final boolean utf8;
        private final int stringsStart;

        StringPool(ByteBuffer pool) {
            this.pool = pool;
            styleCount = pool.getInt(12);
            utf8 = (pool.getInt(16) & UTF8_FLAG) != 0;
            stringsStart = pool.getInt(20);
        }

        String get(int index) {
            int offset = stringsStart + pool.getInt(getUnsignedShort(pool, 2) + index * 4);
            return utf8 ? getUtf8(offset) : getUtf16(offset);
        }

        /**
         * Those with a style come first.
         */
        boolean isStyled(int index) {
            return index < styleCount;
        }

        private String getUtf16(int offset) {
            int length = getUnsignedShort(pool, offset);
            offset += 2;
            if ((length & 0x8000) != 0) {
                length = (length & 0x7fff) << 16 | getUnsignedShort(pool, offset);
                offset += 2;
            }
            return StandardCharsets.UTF_16LE.decode(slice(pool, offset, length * 2)).toString();
        }

        /**
         * The length of it in UTF-16 comes first, then that of the bytes. A character outside of the basic plane is a pair of
         * surrogates with three bytes each, as for the VM.
         */
        private String getUtf8(int offset) {
            offset += (pool.get(offset) & 0x80) != 0 ? 2 : 1;
            int length = pool.get(offset++);
            if ((length & 0x80) != 0) {
                length = (length & 0x7f) << 8 | pool.get(offset++) & 0xff;
            }
            StringBuilder text = new StringBuilder(length);
            for (int end = offset + length; offset < end; ) {
                int b = pool.get(offset++);
                if (b >= 0) {
                    text.append((char) b);
                } else if ((b & 0xe0) == 0xc0) {
                    text.append((char) ((b & 0x1f) << 6 | getTail(offset++)));
                } else if ((b & 0xf0) == 0xe0) {
                    text.append((char) ((b & 0xf) << 12 | getTail(offset++) << 6 | getTail(offset++)));
                } else {
                    text.appendCodePoint((b & 7) << 18 | getTail(offset++) << 12 | getTail(offset++) << 6 | getTail(offset++));
                }
            }
            return text.toString();
        }

        private int getTail(int offset) {
            return pool.get(offset) & 0x3f;
        }

    }

    /**
     * Which phones a value is for: ResTable_config
     */
    private static final class Config {

        private final String language, country, script;
        private final int sdk;
        private final boolean others; // such as the size of the screen

        Config(ByteBuffer config) {
            language = getCode(config, 8, 'a');
            country = getCode(config, 10, '0');
            sdk = getUnsignedShort(config, 24);
            StringBuilder script = new StringBuilder();
            boolean others = false;
            for (int i = 4; i < config.limit(); i++) {
                if (i >= 36 && i < 40) {
                    if (config.get(i) != 0) {
                        script.append((char) config.get(i));
                    }
                } else if ((i < 8 || i >= 12) && (i < 24 || i >= 28)) {
                    others |= config.get(i) != 0;
                }
            }
            this.script = script.toString();
            this.others = others;
        }

        /**
         * @param base the first letter or digit that one of three characters can have, which are packed then
         */
        private static String getCode(ByteBuffer config, int offset, char base) {
            int first = config.get(offset) & 0xff, second = config.get(offset + 1) & 0xff;
            if ((first & 0x80) != 0) {
                return "" + (char) (base + (second & 0x1f)) + (char) (base + (second >> 5 | (first & 3) << 3)) + (char) (base + (first >> 2 & 0x1f));
            }
            return first == 0 ? "" : "" + (char) first + (char) second;
        }

        private static boolean matches(String code, String wanted) {
            return code.isEmpty() || code.equals(wanted);
        }

        boolean matches(Locale locale, int sdk) {
            return this.sdk <= sdk && matches(language, locale.getLanguage()) && matches(country, locale.getCountry()) && matches(script, locale.getScript());
        }

        /**
         * The language counts before the version, as for the phone.
         */
        boolean isBetterThan(Config other) {
            int locale = language.length() + script.length() + country.length();
            int otherLocale = other.language.length() + other.script.length() + other.country.length();
            return locale == otherLocale ? sdk > other.sdk : locale > otherLocale;
        }

    }

    private static final class Package {

        private final Apk apk;
        private final int id;
        private final String name;
        private final StringPool strings, typeNames, keys;
        private final List<Type> types = new ArrayList<>();

        /**
         * @param strings of all packages in the table
         */
        Package(Apk apk, ByteBuffer chunk, StringPool strings) {
            this.apk = apk;
            this.strings = strings;
            id = chunk.getInt(8);
            String name = StandardCharsets.UTF_16LE.decode(slice(chunk, 12, 256)).toString();
            this.name = name.substring(0, name.indexOf('\0'));
            int typeStrings = chunk.getInt(268), keyStrings = chunk.getInt(276);
            typeNames = new StringPool(slice(chunk, typeStrings, chunk.getInt(typeStrings + 4)));
            keys = new StringPool(slice(chunk, keyStrings, chunk.getInt(keyStrings + 4)));
            for (ByteBuffer child : getChunks(chunk, getUnsignedShort(chunk, 2))) {
                int type = getUnsignedShort(child, 0);
                switch (type) {
                    case RES_STRING_POOL_TYPE:
                    case RES_TABLE_TYPE_SPEC_TYPE:
                        break;
                    case RES_TABLE_TYPE_TYPE:
                        types.add(new Type(this, child));
                        break;
                    default: // a value is not in it
                        log.warn("{}: chunk 0x{} of {} bytes in package {} is not read", apk, Integer.toHexString(type), child.limit(), name);
                }
            }
        }

    }

    /**
     * The values of the resources of one type for one configuration: ResTable_type
     */
    private static final class Type {

        private static final int FLAG_SPARSE = 1, FLAG_OFFSET16 = 2;
        private static final int NO_ENTRY = -1;

        private final Package owner;
        private final ByteBuffer chunk;
        private final int id;
        private final int flags;
        private final int offsets; // where they are
        private final int entryCount;
        private final Config config;

        Type(Package owner, ByteBuffer chunk) {
            this.owner = owner;
            this.chunk = chunk;
            id = chunk.get(8) & 0xff;
            flags = chunk.get(9);
            if ((flags & ~(FLAG_SPARSE | FLAG_OFFSET16)) != 0) {
                throw new IllegalStateException(owner.apk + ": flags 0x" + Integer.toHexString(flags) + " of the resources of type " + getName());
            }
            offsets = getUnsignedShort(chunk, 2);
            entryCount = chunk.getInt(12);
            config = new Config(slice(chunk, 20, chunk.getInt(20)));
        }

        String getName() {
            return owner.typeNames.get(id - 1);
        }

        private int getOffset(int position) {
            if ((flags & FLAG_SPARSE) != 0) {
                return getUnsignedShort(chunk, offsets + position * 4 + 2) * 4;
            }
            if ((flags & FLAG_OFFSET16) != 0) {
                int offset = getUnsignedShort(chunk, offsets + position * 2);
                return offset == 0xffff ? NO_ENTRY : offset * 4;
            }
            return chunk.getInt(offsets + position * 4);
        }

        /**
         * @return the number of the resource among those of the type
         */
        private int getIndex(int position) {
            return (flags & FLAG_SPARSE) == 0 ? position : getUnsignedShort(chunk, offsets + position * 4);
        }

        private Entry getEntry(int position) {
            int offset = getOffset(position);
            return offset == NO_ENTRY ? null : new Entry(this, owner.id << 24 | id << 16 | getIndex(position), chunk.getInt(16) + offset);
        }

        /**
         * @return null when it has no value for this configuration
         */
        Entry findEntry(int index) {
            if ((flags & FLAG_SPARSE) == 0) {
                return index < entryCount ? getEntry(index) : null;
            }
            for (int i = 0; i < entryCount; i++) {
                if (getIndex(i) == index) {
                    return getEntry(i);
                }
            }
            return null;
        }

        Entry findEntry(String name) {
            for (int i = 0; i < entryCount; i++) {
                Entry entry = getEntry(i);
                if (entry != null && entry.getName().equals(name)) {
                    return entry;
                }
            }
            return null;
        }

    }

    private static final class Entry {

        private static final int FLAG_COMPLEX = 1, FLAG_COMPACT = 8;

        private final Type type;
        private final int id;
        private final int offset;
        private final int flags;

        Entry(Type type, int id, int offset) {
            this.type = type;
            this.id = id;
            this.offset = offset;
            flags = getUnsignedShort(type.chunk, offset + 2);
        }

        String getName() {
            return type.owner.keys.get((flags & FLAG_COMPACT) != 0 ? getUnsignedShort(type.chunk, offset) : type.chunk.getInt(offset + 4));
        }

        boolean isComplex() {
            return (flags & FLAG_COMPLEX) != 0;
        }

        private Value getValue(int offset) {
            return new Value(type.owner, type.chunk.get(offset + 3) & 0xff, type.chunk.getInt(offset + 4));
        }

        Value getValue() {
            return (flags & FLAG_COMPACT) != 0 ? new Value(type.owner, flags >> 8, type.chunk.getInt(offset + 4)) : getValue(offset + 8);
        }

        /**
         * @return those of an array, in order
         */
        List<Value> getItems() {
            List<Value> items = new ArrayList<>();
            int count = type.chunk.getInt(offset + 12);
            for (int i = 0; i < count; i++) {
                items.add(getValue(offset + 16 + i * 12 + 4)); // each has a name before
            }
            return items;
        }

    }

    /**
     * Res_value
     */
    public static final class Value {

        private final Package owner;
        public final int type;
        public final int data;

        private Value(Package owner, int type, int data) {
            this.owner = owner;
            this.type = type;
            this.data = data;
        }

        public boolean isInt() {
            return type >= TYPE_FIRST_INT && type <= TYPE_LAST_INT;
        }

        /**
         * @return whether parts of the text look different, which {@link #getText()} does not tell of
         */
        public boolean isStyled() {
            return type == TYPE_STRING && owner.strings.isStyled(data);
        }

        /**
         * @return as TypedValue.coerceToString gives it
         */
        public String getText() {
            switch (type) {
                case TYPE_NULL:
                    return null;
                case TYPE_STRING:
                    return owner.strings.get(data);
                case TYPE_FLOAT:
                    return Float.toString(Float.intBitsToFloat(data));
                case TYPE_FIRST_INT:
                    return Integer.toString(data);
                case TYPE_INT_HEX:
                    return "0x" + Integer.toHexString(data);
                case TYPE_INT_BOOLEAN:
                    return Boolean.toString(data != 0);
                default:
                    if (type >= TYPE_FIRST_COLOR && type <= TYPE_LAST_INT) {
                        return "#" + Integer.toHexString(data);
                    }
                    throw new UnsupportedOperationException("The text of a value of type 0x" + Integer.toHexString(type) + ", data=0x" + Integer.toHexString(data));
            }
        }

        /**
         * @return the content of the file that this is the path of, null when the APK does not have it
         */
        public byte[] getFileData() {
            return owner.apk.getFileData(getText());
        }

    }

    private static String toHex(int id) {
        return "0x" + Integer.toHexString(id);
    }

    /**
     * @return the entries of a resource, one for each configuration
     * @throws UnsupportedOperationException for one of the system, or of another package that the APKs do not have
     */
    private List<Entry> getEntries(int id) {
        List<Entry> entries = new ArrayList<>();
        boolean known = id >>> 24 == APP_PACKAGE;
        for (Package p : packages) {
            if (p.id == id >>> 24) {
                known = true;
                p.types.stream().filter(type -> type.id == (id >> 16 & 0xff)).map(type -> type.findEntry(id & 0xffff)).filter(Objects::nonNull).forEach(entries::add);
            }
        }
        if (!known) {
            throw new UnsupportedOperationException("Resource " + toHex(id) + " is not of the app");
        }
        return entries;
    }

    /**
     * What depends on more than the language and the version of Android is not chosen: a value for any phone is taken then.
     */
    private Entry findEntry(int id) {
        Entry best = null, other = null;
        for (Entry entry : getEntries(id)) {
            Config config = entry.type.config;
            if (!config.matches(locale, sdk)) {
                continue;
            }
            if (config.others) {
                other = entry;
            } else if (best == null || config.isBetterThan(best.type.config)) {
                best = entry;
            }
        }
        if (best == null && other != null) {
            throw new UnsupportedOperationException("Resource " + toHex(id) + " " + getName(id) + " depends on the screen or another part of the phone");
        }
        if (other != null) {
            log.warn("Resource {} {} has other values for some phones", toHex(id), getName(id));
        }
        return best;
    }

    private Value resolve(Value value) {
        while (value != null && value.type == TYPE_REFERENCE) {
            value = getValue(value.data);
        }
        return value;
    }

    /**
     * @return the value, that of another resource for a reference to it, null when there is no such resource or it has more
     * than one
     */
    public Value getValue(int id) {
        Entry entry = findEntry(id);
        return entry == null || entry.isComplex() ? null : resolve(entry.getValue());
    }

    /**
     * @return the values of an array, null when there is no such resource
     */
    public List<Value> getArray(int id) {
        Entry entry = findEntry(id);
        if (entry == null || !entry.isComplex()) {
            return null;
        }
        List<Value> values = entry.getItems();
        values.replaceAll(this::resolve);
        return values;
    }

    /**
     * @return such as <code>com.example.app:string/app_name</code>, null when there is no such resource
     */
    public String getName(int id) {
        List<Entry> entries = getEntries(id);
        if (entries.isEmpty()) {
            return null;
        }
        Entry entry = entries.get(0);
        return entry.type.owner.name + ":" + entry.type.getName() + "/" + entry.getName();
    }

    /**
     * @return the number of a resource, 0 when there is none
     */
    public int getIdentifier(String name, String type, String packageName) {
        for (Package p : packages) {
            if (!p.name.equals(packageName)) {
                continue;
            }
            for (Type t : p.types) {
                Entry entry = t.getName().equals(type) ? t.findEntry(name) : null;
                if (entry != null) {
                    return entry.id;
                }
            }
        }
        return 0;
    }

}
