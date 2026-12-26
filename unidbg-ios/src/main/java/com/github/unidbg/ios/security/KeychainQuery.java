package com.github.unidbg.ios.security;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A dictionary that SecItemAdd, SecItemCopyMatching, SecItemUpdate and SecItemDelete take.
 */
final class KeychainQuery {

    static final String CLASS = "class";
    static final String VALUE_DATA = "v_Data";
    static final String VALUE_PERSISTENT_REFERENCE = "v_PersistentRef";
    private static final String MATCH_PREFIX = "m_";
    private static final String MATCH_LIMIT = "m_Limit";
    private static final String MATCH_ITEM_LIST = "m_ItemList"; // this one and the next make no difference to what a device finds
    private static final String MATCH_CASE_INSENSITIVE = "m_CaseInsensitive";
    private static final String RETURN_PREFIX = "r_";
    private static final String IDENTITY = "idnt";
    private static final String USE_PREFIX = "u_";
    private static final String USE_AUTHENTICATION_UI = "u_AuthUI";
    private static final String USE_NO_AUTHENTICATION_UI = "u_NoAuthUI";
    private static final String USE_AUTHENTICATION_CONTEXT = "u_AuthCtx"; // as LAContext gives it, true when the user may be asked

    /**
     * What makes no difference here: what the user, who agrees to everything, is told, and that it is the keychain of iOS.
     */
    private static final Collection<String> UNUSED = Arrays.asList("u_OpPrompt", "nleg");

    static final long LIMIT_ALL = -1; // as each other negative one

    KeychainTable table; // null when a reference tells the item
    boolean identity; // is a certificate with its private key
    byte[] data;
    final Map<String, Object> attributes = new LinkedHashMap<>();
    Map<?, ?> accessControl; // null when it was not given. It counts for a new item, and not for what is found
    boolean failsForUser, skipsForUser; // when the user has to agree to that an item is used
    byte[] persistentReference; // null for a query by attributes
    boolean hasMatch; // whether one of the keys of kSecMatch* was given, apart from the limit
    boolean returnData, returnAttributes, returnReference, returnPersistentReference;
    Long limit; // null when it was not given

    static KeychainQuery parse(byte[] query) throws KeychainException {
        KeychainQuery parsed = new KeychainQuery();
        Map<?, ?> dictionary = (Map<?, ?>) DerPropertyList.decode(query);
        for (Map.Entry<?, ?> entry : dictionary.entrySet()) {
            parsed.add((String) entry.getKey(), entry.getValue());
        }
        if (parsed.table == null && !parsed.identity && parsed.persistentReference == null) {
            throw new KeychainException(KeychainException.errSecParam, "query missing class name");
        }
        if (parsed.persistentReference != null && parsed.hasMoreThanReference()) {
            throw new KeychainException(KeychainException.errSecParam, "attributes to query illegal; both row_id and other attributes can't be searched at the same time");
        }
        if (parsed.table != null) {
            for (String name : parsed.attributes.keySet()) {
                if (!parsed.table.hasColumn(name)) {
                    throw new KeychainException(KeychainException.errSecParam, "add_use: unknown key " + name);
                }
            }
        }
        return parsed;
    }

    private boolean hasMoreThanReference() {
        return !attributes.isEmpty() || table != null && !new String(persistentReference, 0, 4, StandardCharsets.UTF_8).equals(table.code);
    }

    private void add(String name, Object value) throws KeychainException {
        switch (name) {
            case CLASS:
                setClass(value);
                break;
            case VALUE_DATA:
                data = toData(value);
                break;
            case VALUE_PERSISTENT_REFERENCE:
                persistentReference = (byte[]) value;
                break;
            case KeychainTable.ACCESS_CONTROL:
                accessControl = (Map<?, ?>) value;
                break;
            case USE_AUTHENTICATION_UI:
                failsForUser |= "u_AuthUIF".equals(value);
                skipsForUser = "u_AuthUIS".equals(value);
                break;
            case USE_NO_AUTHENTICATION_UI:
                failsForUser |= (Boolean) value;
                break;
            case USE_AUTHENTICATION_CONTEXT:
                failsForUser |= !(Boolean) value;
                break;
            case MATCH_LIMIT:
                limit = toLimit(value);
                break;
            case MATCH_ITEM_LIST:
            case MATCH_CASE_INSENSITIVE:
                hasMatch = true;
                break;
            default:
                if (name.startsWith(RETURN_PREFIX)) {
                    addReturn(name, value);
                } else if (!UNUSED.contains(name)) {
                    if (name.startsWith(MATCH_PREFIX) || name.startsWith(USE_PREFIX) || name.startsWith("v_")) {
                        throw new UnsupportedOperationException("Keychain query with " + name + "=" + value);
                    }
                    attributes.put(name, KeychainTable.toColumn(name, value));
                }
                break;
        }
    }

    private void setClass(Object value) throws KeychainException {
        if (IDENTITY.equals(value)) {
            identity = true;
            return;
        }
        table = KeychainTable.find(value);
        if (table == null) {
            throw new KeychainException(KeychainException.errSecParam, "can't find class named: " + value);
        }
    }

    static byte[] toData(Object value) throws KeychainException {
        if (value instanceof byte[]) {
            return (byte[]) value;
        }
        throw new KeychainException(KeychainException.errSecParam, "set_data: value " + value + " is not type data");
    }

    private static long toLimit(Object value) throws KeychainException {
        if (value instanceof Long) {
            return (Long) value;
        }
        switch ((String) value) {
            case "m_LimitOne":
                return 1;
            case "m_LimitAll":
                return LIMIT_ALL;
            default:
                throw new KeychainException(KeychainException.errSecParam, "unsupported match limit " + value);
        }
    }

    private void addReturn(String name, Object value) throws KeychainException {
        if (!(value instanceof Boolean)) {
            throw new KeychainException(KeychainException.errSecParam, "add_return: value " + value + " is not CFBoolean");
        }
        boolean wanted = (Boolean) value;
        switch (name) {
            case "r_Data":
                returnData = wanted;
                break;
            case "r_Attributes":
                returnAttributes = wanted;
                break;
            case "r_Ref":
                returnReference = wanted;
                break;
            case "r_PersistentRef":
                returnPersistentReference = wanted;
                break;
            default:
                throw new UnsupportedOperationException("Keychain query with " + name + "=" + value);
        }
    }

    boolean returnsNothing() {
        return !returnData && !returnAttributes && !returnReference && !returnPersistentReference;
    }

}
