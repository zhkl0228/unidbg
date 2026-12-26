package com.github.unidbg.ios.security;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * A class of the items of the keychain, with the columns that securityd has for it. Those that tell items apart have a value
 * even when an item is added without.
 */
enum KeychainTable {

    GENERIC_PASSWORD("genp", "ak", "desc icmt crtr type scrp labl alis invi nega cusi prot gena",
            "acct", "", "svce", ""),
    INTERNET_PASSWORD("inet", "ak", "desc icmt crtr type scrp labl alis invi nega cusi prot",
            "acct", "", "sdmn", "", "srvr", "", "ptcl", 0L, "atyp", "", "port", 0L, "path", ""),
    CERTIFICATE("cert", "dk", "cenc labl alis subj skid pkhh",
            "ctyp", 0L, "issr", new byte[0], "slnr", new byte[0]),
    KEY("keys", "ak", "labl alis perm priv modi sens asen extr next encr decr drve sign vrfy snrc vyrc wrap unwp",
            "kcls", 0L, "klbl", new byte[0], "atag", "", "crtr", 0L, "type", 0L, "bsiz", 0L, "esiz", 0L,
            "sdat", Instant.parse("2001-01-01T00:00:00Z"), "edat", Instant.parse("2001-01-01T00:00:00Z"));

    static final String ACCESS_GROUP = "agrp";
    static final String ACCESSIBLE = "pdmn";
    static final String ACCESS_CONTROL = "accc"; // since iOS 8, as the next two
    private static final String TOKEN = "tkid";
    private static final String SYNC_VIEW_HINT = "vwht";
    static final String SYNCHRONIZABLE = "sync";
    static final String TOMBSTONE = "tomb";
    static final String CREATION_DATE = "cdat";
    static final String MODIFICATION_DATE = "mdat";

    /**
     * The columns whose text becomes a number when it is one.
     */
    private static final Set<String> NUMBERS = new HashSet<>(Arrays.asList(("crtr type scrp invi nega cusi ptcl port ctyp cenc kcls bsiz esiz perm priv modi sens asen extr " +
            "next encr decr drve sign vrfy snrc vyrc wrap unwp sync tomb").split(" ")));

    private static final Set<String> DATES = new HashSet<>(Arrays.asList(CREATION_DATE, MODIFICATION_DATE, "sdat", "edat"));

    final String code; // kSecClass has it
    final String accessible; // when an item is added without
    private final Set<String> columns = new HashSet<>();
    private final Map<String, Object> keys = new LinkedHashMap<>(); // that tell items apart, with the values for an item without

    /**
     * @param keys names and values
     */
    KeychainTable(String code, String accessible, String columns, Object... keys) {
        this.code = code;
        this.accessible = accessible;
        for (int i = 0; i < keys.length; i += 2) {
            this.keys.put((String) keys[i], keys[i + 1]);
        }
        this.columns.addAll(Arrays.asList(columns.split(" ")));
        this.columns.addAll(this.keys.keySet());
        this.columns.addAll(Arrays.asList(ACCESS_GROUP, ACCESSIBLE, ACCESS_CONTROL, TOKEN, SYNC_VIEW_HINT, SYNCHRONIZABLE, TOMBSTONE, CREATION_DATE, MODIFICATION_DATE));
    }

    /**
     * @return null when there is none of the code
     */
    static KeychainTable find(Object code) {
        return Arrays.stream(values()).filter(table -> table.code.equals(code)).findFirst().orElse(null);
    }

    static boolean isDate(String column) {
        return DATES.contains(column);
    }

    boolean hasColumn(String name) {
        return columns.contains(name);
    }

    Map<String, Object> getDefaults() {
        return keys;
    }

    /**
     * @return what no other item of the table has as well
     */
    List<Object> getIdentity(Map<String, Object> attributes) {
        List<Object> identity = keys.keySet().stream().map(attributes::get).map(KeychainTable::toComparable).collect(Collectors.toList());
        identity.add(attributes.get(ACCESS_GROUP));
        identity.add(attributes.get(SYNCHRONIZABLE));
        return identity;
    }

    /**
     * @return what stands for the value of a query or of an item in the table
     */
    static Object toColumn(String name, Object value) {
        if (NUMBERS.contains(name)) {
            if (value instanceof Boolean) {
                return (Boolean) value ? 1L : 0L;
            } else if (value instanceof String && !((String) value).isEmpty() && ((String) value).chars().allMatch(c -> c >= '0' && c <= '9')) {
                return Long.parseLong((String) value);
            }
        }
        return value;
    }

    /**
     * Text is the same as the data that it is made of.
     */
    static Object toComparable(Object value) {
        return value instanceof String ? ByteBuffer.wrap(((String) value).getBytes(StandardCharsets.UTF_8)) : value instanceof byte[] ? ByteBuffer.wrap((byte[]) value) : value;
    }

    @Override
    public String toString() {
        return code;
    }

}
