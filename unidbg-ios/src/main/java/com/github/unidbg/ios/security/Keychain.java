package com.github.unidbg.ios.security;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.PropertyListParser;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * The keychain as securityd has it, in a property list in place of its database: one array of items for each class. A date is
 * there as text, since a property list has only its seconds.
 */
final class Keychain {

    private static final Logger log = LoggerFactory.getLogger(Keychain.class);

    private static final Collection<String> ACCESSIBLE = Arrays.asList("ak", "ck", "dk", "aku", "cku", "dku", "akpu");
    private static final String ID = "rowid";

    private final File file;
    private final List<String> groups; // that the process may use, the first of which is the one of new items
    private final boolean newerSystem;
    private final Map<KeychainTable, Map<Long, KeychainItem>> items = new TreeMap<>();

    /**
     * @param newerSystem whether to answer as iOS 8 and later do, and not as iOS 7.1
     */
    Keychain(File file, List<String> groups, boolean newerSystem) {
        this.file = file;
        this.groups = groups;
        this.newerSystem = newerSystem;
        for (KeychainTable table : KeychainTable.values()) {
            items.put(table, new TreeMap<>());
        }
        if (file.exists()) {
            load();
        }
    }

    private void load() {
        NSDictionary dictionary;
        try {
            dictionary = (NSDictionary) PropertyListParser.parse(file);
        } catch (Exception e) {
            throw new IllegalStateException("Read keychain " + file, e);
        }
        dictionary.forEach((name, array) -> {
            KeychainTable table = KeychainTable.find(name);
            for (NSObject element : ((NSArray) array).getArray()) {
                Map<String, Object> attributes = new LinkedHashMap<>();
                ((NSDictionary) element).forEach((key, value) -> attributes.put(key, fromJavaObject(key, value.toJavaObject())));
                long id = (Long) attributes.remove(ID);
                byte[] data = (byte[]) attributes.remove(KeychainQuery.VALUE_DATA);
                items.get(table).put(id, new KeychainItem(table, id, attributes, data));
            }
        });
    }

    private static Object fromJavaObject(String column, Object value) {
        if (value instanceof Number) {
            return ((Number) value).longValue();
        }
        return KeychainTable.isDate(column) ? Instant.parse((String) value) : value;
    }

    private void save() {
        NSDictionary dictionary = new NSDictionary();
        items.forEach((table, all) -> dictionary.put(table.code, NSObject.fromJavaObject(all.values().stream().map(Keychain::toDictionary).collect(Collectors.toList()))));
        try {
            FileUtils.forceMkdir(file.getParentFile());
            PropertyListParser.saveAsXML(dictionary, file);
        } catch (IOException e) {
            throw new IllegalStateException("Write keychain " + file, e);
        }
    }

    private static NSDictionary toDictionary(KeychainItem item) {
        NSDictionary dictionary = new NSDictionary();
        dictionary.put(ID, item.id);
        item.attributes.forEach((name, value) -> dictionary.put(name, value instanceof Instant ? value.toString() : value));
        if (item.data != null) {
            dictionary.put(KeychainQuery.VALUE_DATA, item.data);
        }
        return dictionary;
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.MICROS);
    }

    /**
     * @return what the query wants of the new item, null for nothing
     */
    Object add(KeychainQuery query) throws KeychainException {
        if (query.table == null || query.persistentReference != null) {
            throw new UnsupportedOperationException("Add to the keychain: identity=" + query.identity + ", attributes=" + query.attributes);
        }
        checkIsNotSkipping(query);
        Map<String, Object> given = new LinkedHashMap<>(query.attributes);
        if (query.accessControl != null) {
            putAccessControl(given, query.accessControl);
        }
        Map<String, Object> attributes = new LinkedHashMap<>(query.table.getDefaults());
        attributes.put(KeychainTable.ACCESS_GROUP, groups.get(0));
        attributes.put(KeychainTable.ACCESSIBLE, query.table.accessible);
        attributes.put(KeychainTable.SYNCHRONIZABLE, 0L);
        attributes.putAll(given);
        attributes.put(KeychainTable.TOMBSTONE, 0L);
        Instant now = now();
        attributes.put(KeychainTable.CREATION_DATE, now);
        attributes.put(KeychainTable.MODIFICATION_DATE, now);
        if (newerSystem) {
            checkAccess(attributes, KeychainException.errSecMissingEntitlement, "explicit accessGroup " + attributes.get(KeychainTable.ACCESS_GROUP) + " not in client access " + groups);
        } else {
            checkAccess(attributes, KeychainException.errSecNoAccessForItem, "NoAccessForItem");
        }

        if (query.hasMatch || query.limit != null) {
            log.info("Item that is not added since it was given with a key of kSecMatch*: attributes={}", attributes);
            return null; // as on a device, which tells of no error
        }

        Map<Long, KeychainItem> table = items.get(query.table);
        long id = table.keySet().stream().mapToLong(Long::longValue).max().orElse(0) + 1;
        KeychainItem item = new KeychainItem(query.table, id, attributes, query.data);
        if (table.values().stream().anyMatch(other -> other.getIdentity().equals(item.getIdentity()))) {
            throw new KeychainException(KeychainException.errSecDuplicateItem, "duplicate item " + item);
        }
        table.put(id, item);
        save();
        log.debug("add item={}", item);
        return query.returnsNothing() ? null : item.getResultOfAdd(query);
    }

    private static void checkIsNotSkipping(KeychainQuery query) throws KeychainException {
        if (query.skipsForUser) {
            throw new KeychainException(KeychainException.errSecParam, "kSecUseAuthenticationUISkip is allowed only for SecItemCopyMatching");
        }
    }

    /**
     * Has also the attribute that told before iOS 8 when an item is accessible.
     */
    private static void putAccessControl(Map<String, Object> attributes, Map<?, ?> accessControl) throws KeychainException {
        if (attributes.containsKey(KeychainTable.ACCESSIBLE)) {
            throw new KeychainException(KeychainException.errSecParam, "conflicting kSecAccess and kSecAccessControl attributes");
        }
        if (Objects.equals(attributes.get(KeychainTable.SYNCHRONIZABLE), 1L)) {
            throw new KeychainException(KeychainException.errSecParam, "item with kSecAttrAccessControl is not synchronizable");
        }
        attributes.put(KeychainTable.ACCESS_CONTROL, DerPropertyList.encode(accessControl));
        attributes.put(KeychainTable.ACCESSIBLE, accessControl.get("prot"));
    }

    private void checkAccess(Map<String, Object> attributes, int status, String message) throws KeychainException {
        Object accessible = attributes.get(KeychainTable.ACCESSIBLE);
        if (accessible != null && !ACCESSIBLE.contains(accessible)) {
            throw new KeychainException(KeychainException.errSecParam, "accessible attribute " + accessible + " unknown");
        }
        Object group = attributes.get(KeychainTable.ACCESS_GROUP);
        if (group != null && !groups.contains(group)) {
            throw new KeychainException(status, message);
        }
    }

    private List<KeychainItem> find(KeychainQuery query) {
        Map<String, Object> attributes = new LinkedHashMap<>(query.attributes);
        if (query.persistentReference == null) {
            attributes.putIfAbsent(KeychainTable.SYNCHRONIZABLE, 0L);
        }
        attributes.remove(KeychainTable.SYNCHRONIZABLE, "syna"); // any
        List<KeychainItem> found = new ArrayList<>();
        items.forEach((table, all) -> all.values().forEach(item -> {
            if ((query.table == null || query.table == table) && groups.contains((String) item.attributes.get(KeychainTable.ACCESS_GROUP)) && item.matches(attributes) &&
                    (query.persistentReference == null || Arrays.equals(query.persistentReference, item.getPersistentReference()))) {
                found.add(item);
            }
        }));
        return found;
    }

    /**
     * @return what the query wants of the items, null for nothing
     */
    Object copyMatching(KeychainQuery query) throws KeychainException {
        long limit = query.limit == null ? 1 : query.limit;
        List<KeychainItem> found = query.identity ? findIdentities() : find(query);
        if (query.skipsForUser) {
            found.removeIf(KeychainItem::needsUser);
        }
        if (limit >= 0 && limit < found.size()) {
            found = found.subList(0, (int) limit);
        }
        log.debug("copyMatching attributes={}, found={}", query.attributes, found);
        if (found.isEmpty()) {
            throw new KeychainException(KeychainException.errSecItemNotFound, "no matching items found");
        }
        checkUser(query, found);
        if (query.returnsNothing()) {
            return null;
        }
        List<Object> results = found.stream().map(item -> item.getResult(query)).collect(Collectors.toList());
        return limit == 1 ? results.get(0) : results;
    }

    private static void checkUser(KeychainQuery query, List<KeychainItem> found) throws KeychainException {
        if (query.failsForUser && found.stream().anyMatch(KeychainItem::needsUser)) {
            throw new KeychainException(KeychainException.errSecInteractionNotAllowed, "User interaction is not allowed.");
        }
    }

    /**
     * An identity is there with a certificate and the private key to it.
     */
    private List<KeychainItem> findIdentities() {
        for (KeychainItem certificate : items.get(KeychainTable.CERTIFICATE).values()) {
            for (KeychainItem key : items.get(KeychainTable.KEY).values()) {
                if (Arrays.equals((byte[]) certificate.attributes.get("pkhh"), (byte[]) key.attributes.get("klbl"))) {
                    throw new UnsupportedOperationException("Identity in the keychain: certificate=" + certificate + ", key=" + key);
                }
            }
        }
        return Collections.emptyList();
    }

    void update(KeychainQuery query, Map<?, ?> changes) throws KeychainException {
        if (query.returnData || query.returnAttributes || query.returnReference || query.returnPersistentReference) {
            throw new KeychainException(KeychainException.errSecParam, "return data not supported by update");
        }
        if (query.limit != null || query.hasMatch) {
            throw new KeychainException(KeychainException.errSecParam, "match not supported in attributes to update");
        }
        checkIsNotSkipping(query);
        List<KeychainItem> found = find(query);
        if (found.isEmpty()) {
            throw new KeychainException(KeychainException.errSecItemNotFound, "No items updated");
        }
        checkUser(query, found);
        KeychainTable table = found.get(0).table;
        Map<String, Object> attributes = new LinkedHashMap<>();
        Map<?, ?> accessControl = null;
        byte[] data = null;
        for (Map.Entry<?, ?> entry : changes.entrySet()) {
            String name = (String) entry.getKey();
            if (KeychainQuery.VALUE_DATA.equals(name)) {
                data = KeychainQuery.toData(entry.getValue());
            } else if (KeychainTable.ACCESS_CONTROL.equals(name)) {
                accessControl = (Map<?, ?>) entry.getValue();
            } else if (table.hasColumn(name)) {
                attributes.put(name, KeychainTable.toColumn(name, entry.getValue()));
            } else {
                throw new KeychainException(KeychainException.errSecParam, "attribute " + name + " not found in class " + table);
            }
        }
        boolean isFreed = accessControl == null && attributes.containsKey(KeychainTable.ACCESSIBLE); // of an access control
        if (accessControl != null) {
            putAccessControl(attributes, accessControl);
        }
        checkAccess(attributes, KeychainException.errSecNoAccessForItem, "accessGroup " + attributes.get(KeychainTable.ACCESS_GROUP) + " not in " + groups);
        attributes.put(KeychainTable.MODIFICATION_DATE, now());

        Map<Long, KeychainItem> updated = new TreeMap<>(items.get(table));
        for (KeychainItem item : found) {
            KeychainItem changed = item.copy();
            if (isFreed) {
                changed.attributes.remove(KeychainTable.ACCESS_CONTROL);
            }
            changed.attributes.putAll(attributes);
            changed.data = data == null ? item.data : data;
            updated.put(item.id, changed);
        }
        if (new HashSet<>(updated.values().stream().map(KeychainItem::getIdentity).collect(Collectors.toList())).size() < updated.size()) {
            throw new KeychainException("com.apple.utilities.sqlite3", 19, "reset: [19] columns are not unique");
        }
        items.put(table, updated);
        save();
        log.debug("update items={}, attributes={}", found, attributes);
    }

    void delete(KeychainQuery query) throws KeychainException {
        if (query.hasMatch) {
            throw new KeychainException(KeychainException.errSecParam, "match not supported by delete");
        }
        if (query.limit != null) {
            throw new KeychainException(KeychainException.errSecParam, "match limit not supported by delete");
        }
        checkIsNotSkipping(query);
        List<KeychainItem> found = find(query);
        if (found.isEmpty()) {
            throw new KeychainException(KeychainException.errSecItemNotFound, "Delete failed to delete anything");
        }
        found.forEach(item -> items.get(item.table).remove(item.id));
        save();
        log.debug("delete items={}", found);
    }

}
