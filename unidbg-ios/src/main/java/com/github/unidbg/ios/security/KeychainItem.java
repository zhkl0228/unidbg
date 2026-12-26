package com.github.unidbg.ios.security;

import org.apache.commons.codec.digest.DigestUtils;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * An item of the keychain.
 */
final class KeychainItem {

    final KeychainTable table;
    final long id;
    final Map<String, Object> attributes;
    byte[] data; // null for an item without

    KeychainItem(KeychainTable table, long id, Map<String, Object> attributes, byte[] data) {
        this.table = table;
        this.id = id;
        this.attributes = attributes;
        this.data = data;
    }

    KeychainItem copy() {
        return new KeychainItem(table, id, new LinkedHashMap<>(attributes), data);
    }

    /**
     * @return the class and the id, which stay the same as long as the item exists
     */
    byte[] getPersistentReference() {
        return ByteBuffer.allocate(12).put(table.code.getBytes(StandardCharsets.UTF_8)).putLong(id).array();
    }

    boolean matches(Map<String, Object> query) {
        for (Map.Entry<String, Object> entry : query.entrySet()) {
            if (!Objects.equals(KeychainTable.toComparable(entry.getValue()), KeychainTable.toComparable(attributes.get(entry.getKey())))) {
                return false;
            }
        }
        return true;
    }

    /**
     * @return whether the user has to agree to that it is used, or to enter a password
     */
    boolean needsUser() {
        byte[] accessControl = (byte[]) attributes.get(KeychainTable.ACCESS_CONTROL);
        if (accessControl == null) {
            return false;
        }
        Map<?, ?> operations = (Map<?, ?>) ((Map<?, ?>) DerPropertyList.decode(accessControl)).get("acl");
        return operations.get("od") instanceof Map || operations.get("prp") == Boolean.TRUE;
    }

    List<Object> getIdentity() {
        return table.getIdentity(attributes);
    }

    /**
     * What a query that finds it gets.
     */
    Object getResult(KeychainQuery query) {
        return getResult(query, new LinkedHashMap<>(attributes));
    }

    /**
     * What the query that has added it gets: also a hash of it, and nothing of its deletion.
     */
    Object getResultOfAdd(KeychainQuery query) {
        Map<String, Object> all = new LinkedHashMap<>(attributes);
        if (data != null) {
            all.put(KeychainQuery.VALUE_DATA, data);
        }
        byte[] hash = DigestUtils.sha1(DerPropertyList.encode(all));
        all.remove(KeychainQuery.VALUE_DATA);
        all.remove(KeychainTable.TOMBSTONE);
        all.put("sha1", hash);
        return getResult(query, all);
    }

    private Object getResult(KeychainQuery query, Map<String, Object> all) {
        if (!query.returnAttributes && !query.returnReference) {
            if (query.returnPersistentReference && !query.returnData) {
                return getPersistentReference();
            } else if (query.returnData && !query.returnPersistentReference) {
                return data == null ? new byte[0] : data;
            }
            all.clear();
        }
        all.computeIfPresent(KeychainTable.ACCESS_CONTROL, (name, accessControl) -> DerPropertyList.decode((byte[]) accessControl));
        if ((query.returnData || query.returnReference) && data != null) {
            all.put(KeychainQuery.VALUE_DATA, data);
        }
        if (query.returnReference) {
            all.put(KeychainQuery.CLASS, table.code);
        }
        if (query.returnPersistentReference) {
            all.put(KeychainQuery.VALUE_PERSISTENT_REFERENCE, getPersistentReference());
        }
        return all;
    }

    @Override
    public String toString() {
        return table + "/" + id + attributes;
    }

}
