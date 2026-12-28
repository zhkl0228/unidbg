package com.github.unidbg.ios.mach;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What lsd tells of a type since iOS 14: a UTTypeRecord, which is detached from the database. It has the values of all its
 * properties, by the names of their getters.
 */
final class TypeRecords {

    private static final String DYNAMIC = "_UTDynamicTypeRecord", DECLARED = "_UTDeclaredTypeRecord", UNDECLARED = "_UTUndeclaredTypeRecord", TEXT = "_LSLocalizedStringRecord";
    private static final String DEFAULT_TEXT = "LSDefaultLocalizedValue";

    private final FileTypes types;

    TypeRecords(FileTypes types) {
        this.types = types;
    }

    /**
     * @return null when nobody declares the type
     */
    Map<String, Object> get(String identifier) {
        FileTypes.Type type = types.get(identifier);
        return FileTypes.isDynamic(identifier) ? createDynamic(identifier) : type == null ? null : createDeclared(type);
    }

    Map<String, Object> getAll(Collection<?> identifiers) {
        Map<Object, Object> records = new LinkedHashMap<>();
        for (Object identifier : identifiers) {
            Map<String, Object> record = get((String) identifier);
            if (record != null) {
                records.put(identifier, record);
            }
        }
        return NsXpcService.createDictionary(records);
    }

    /**
     * @param parent what the types have to be a kind of, or null
     * @return those with the tag, or the dynamic one for it
     */
    List<Map<String, Object>> find(String tag, String tagClass, String parent) {
        List<Map<String, Object>> records = new ArrayList<>();
        for (FileTypes.Type type : types.find(tagClass, tag, parent)) {
            records.add(createDeclared(type));
        }
        return records.isEmpty() ? Collections.singletonList(createDynamic(FileTypes.createDynamic(tagClass, tag, parent))) : records;
    }

    /**
     * @param degree how far the types may be away: up to that many parents, or below 0 children
     * @return the records, and how far each is away
     */
    List<?> findRelated(String identifier, long degree) {
        Map<String, Long> degrees = new LinkedHashMap<>();
        Set<String> last = Collections.singleton(identifier);
        for (long i = 1; !last.isEmpty() && (degree > 0 ? i <= degree : -i >= degree); i++) {
            Set<String> next = new LinkedHashSet<>();
            for (String type : last) {
                next.addAll(degree > 0 ? types.getParents(type) : types.getChildren(type));
            }
            next.removeAll(degrees.keySet());
            for (String type : next) {
                degrees.put(type, degree > 0 ? i : -i);
            }
            last = next;
        }
        List<Object> records = new ArrayList<>(), distances = new ArrayList<>();
        for (Map.Entry<String, Long> entry : degrees.entrySet()) {
            Map<String, Object> record = get(entry.getKey());
            if (record != null) {
                records.add(record);
                distances.add(entry.getValue());
            }
        }
        return Arrays.asList(NsXpcService.createArray(records.toArray()), NsXpcService.createArray(distances.toArray()));
    }

    private static Map<String, Object> createRecord(String className, Map<String, Object> properties) {
        for (Map.Entry<String, Object> property : properties.entrySet()) {
            if (property.getValue() == null) {
                property.setValue(NsXpcService.createObject("__LSRECORD_NULL_PLACEHOLDER__"));
            }
        }
        Map<String, Object> record = NsXpcService.createObject(className);
        record.put("resolvedProperties", NsXpcService.createDictionary(properties));
        record.put("tableID", 0);
        record.put("unitID", 0);
        record.put("intentionallyInvalid", false);
        return record;
    }

    private Map<String, Object> createDynamic(String identifier) {
        return createWithIdentifier(DYNAMIC, identifier);
    }

    Map<String, Object> createUndeclared(String identifier) {
        return createWithIdentifier(UNDECLARED, identifier);
    }

    private Map<String, Object> createWithIdentifier(String className, String identifier) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("pedigree", createSet(types.getPedigree(identifier)));
        properties.put("iconDictionary", null);
        properties.put("iconResourceBundleURL", null);
        Map<String, Object> record = createRecord(className, properties);
        record.put("identifier", identifier);
        return record;
    }

    private Map<String, Object> createDeclared(FileTypes.Type type) {
        Map<String, Object> tags = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : type.getTags().entrySet()) {
            tags.put(entry.getKey(), NsXpcService.createArray(entry.getValue().toArray()));
        }
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("identifier", type.getIdentifier());
        properties.put("version", type.getVersion());
        properties.put("_rawFlags", type.getRecordFlags());
        properties.put("declaration", createPropertyList(createDeclaration(type, tags)));
        properties.put("tagSpecification", createPropertyList(tags));
        properties.put("referenceURL", type.getReference() == null ? null : NsXpcService.createURL(type.getReference()));
        properties.put("pedigree", createSet(types.getPedigree(type.getIdentifier())));
        properties.put("parentTypeIdentifiers", createOrderedSet(type.getParents()));
        properties.put("childTypeIdentifiers", createSet(types.getChildren(type.getIdentifier())));
        properties.put("_localizedDescription", type.getDescription() == null ? null : createRecord(TEXT, new LinkedHashMap<>(Collections.singletonMap(
                "_allUnsanitizedStringValues", NsXpcService.createDictionary(Collections.singletonMap(DEFAULT_TEXT, type.getDescription()))))));
        properties.put("_declaringBundleRecord", null);
        properties.put("_declaringBundleBookmark", null);
        properties.put("_delegatePath", null);
        properties.put("iconDictionary", type.getIcons().isEmpty() ? null :
                NsXpcService.createDictionary(Collections.singletonMap("UTTypeIconFiles", NsXpcService.createArray(type.getIcons().toArray()))));
        properties.put("iconResourceBundleURL", null);
        return createRecord(DECLARED, properties);
    }

    private static Map<String, Object> createDeclaration(FileTypes.Type type, Map<String, Object> tags) {
        Map<String, Object> declaration = new LinkedHashMap<>();
        declaration.put("UTTypeIdentifier", type.getIdentifier());
        declaration.put("UTTypeVersion", type.getVersion());
        declaration.put("UTTypeDescription", type.getDescription());
        declaration.put("UTTypeTagSpecification", tags.isEmpty() ? null : NsXpcService.createDictionary(tags));
        declaration.put("UTTypeConformsTo", type.getParents().isEmpty() ? null : NsXpcService.createArray(type.getParents().toArray()));
        declaration.put("UTTypeReferenceURL", type.getReference());
        declaration.values().removeIf(value -> value == null);
        return declaration;
    }

    private static Map<String, Object> createPropertyList(Map<String, Object> values) {
        if (values.isEmpty()) {
            return NsXpcService.createObject("_LSEmptyPropertyList");
        }
        Map<String, Object> list = NsXpcService.createObject("_LSDictionaryBackedPropertyList");
        list.put("plist", NsXpcService.createDictionary(values));
        return list;
    }

    static Map<String, Object> createSet(Collection<String> elements) {
        Map<String, Object> set = NsXpcService.createObject("NSSet");
        set.put("NS.objects", new ArrayList<>(elements));
        return set;
    }

    private static Map<String, Object> createOrderedSet(List<String> elements) {
        Map<String, Object> set = NsXpcService.createObject("NSOrderedSet");
        for (int i = 0; i < elements.size(); i++) {
            set.put("NS.object." + i, elements.get(i));
        }
        return set;
    }

}
