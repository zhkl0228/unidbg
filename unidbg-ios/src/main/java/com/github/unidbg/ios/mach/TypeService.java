package com.github.unidbg.ios.mach;

import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.ToIntFunction;

/**
 * The part of lsd that knows the types of files, which the UTType functions of a firmware ask for them, and NSURL for the type of
 * a file.
 */
public final class TypeService extends NsXpcService {

    public static final String SERVICE_NAME = "com.apple.lsd.mapdb";

    static final String SYSTEM_TYPES = "/System/Library/CoreServices/MobileCoreTypes.bundle";

    private final FileTypes types;
    private final TypeRecords records;
    private final int systemVersion;
    private final ToIntFunction<String> modes;

    /**
     * @param app   the bundle of the program, or null
     * @param files gives the content of a file of the guest
     * @param modes gives the st_mode of one, and of a symbolic link that of itself
     */
    public TypeService(String app, int systemVersion, Function<String, byte[]> files, ToIntFunction<String> modes) {
        this.systemVersion = systemVersion;
        types = new FileTypes(app == null ? Collections.singleton(SYSTEM_TYPES) : Arrays.asList(SYSTEM_TYPES, app), files);
        this.modes = modes;
        records = new TypeRecords(types);
    }

    @Override
    protected List<?> invoke(String selector, List<?> arguments) {
        switch (selector) {
            case "resolveQueries:completionHandler:": // up to iOS 10
            case "resolveQueries:legacySPI:completionHandler:":
                return resolve(getElements(arguments.get(0)));
            case "getResourceValuesForKeys:URL:preferredLocalizations:completionHandler:":
                return getValues(getElements(arguments.get(0)), (Map<?, ?>) arguments.get(1));
            case "getResourceValuesForKeys:mimic:preferredLocalizations:completionHandler:": // since iOS 17, with what the app knows of the file
                return getValues(getElements(arguments.get(0)), (Map<?, ?>) ((Map<?, ?>) arguments.get(1)).get("url"));
            case "getTypeRecordWithIdentifier:completionHandler:": // these since iOS 14
                return Collections.singletonList(records.get((String) arguments.get(0)));
            case "getTypeRecordWithIdentifier:allowUndeclared:completionHandler:": { // since iOS 15
                Map<String, Object> record = records.get((String) arguments.get(0));
                return Collections.singletonList(record == null && (Boolean) arguments.get(1) ? records.createUndeclared((String) arguments.get(0)) : record);
            }
            case "getTypeRecordsWithIdentifiers:completionHandler:":
                return Collections.singletonList(records.getAll(getElements(arguments.get(0))));
            case "getTypeRecordWithTag:ofClass:conformingToIdentifier:completionHandler:":
                return Collections.singletonList(findRecords(arguments).get(0));
            case "getTypeRecordsWithTag:ofClass:conformingToIdentifier:completionHandler:":
                return Collections.singletonList(createArray(findRecords(arguments).toArray()));
            case "getRelatedTypesOfTypeWithIdentifier:maximumDegreeOfSeparation:completionHandler:": {
                List<?> related = records.findRelated((String) arguments.get(0), (Long) arguments.get(1));
                return systemVersion < 26 ? related : Arrays.asList(related.get(0), related.get(1), null); // and an error
            }
            case "getWhetherTypeIdentifier:conformsToTypeIdentifier:completionHandler:":
                return Collections.singletonList(types.conforms((String) arguments.get(0), (String) arguments.get(1)));
            default:
                return null;
        }
    }

    private List<Map<String, Object>> findRecords(List<?> arguments) {
        return records.find((String) arguments.get(0), (String) arguments.get(1), (String) arguments.get(2));
    }

    private static List<?> getElements(Object collection) {
        return (List<?>) ((Map<?, ?>) collection).get("NS.objects");
    }

    private List<?> resolve(List<?> queries) {
        Map<Object, Object> results = new LinkedHashMap<>();
        for (Object query : queries) {
            List<?> result = resolve((Map<?, ?>) query);
            if (result == null) {
                return null;
            }
            results.put(query, createArray(result.toArray()));
        }
        return Arrays.asList(createDictionary(results), null);
    }

    private List<?> resolve(Map<?, ?> query) {
        switch ((String) query.get(BinaryPlist16.CLASS)) {
            case "_UTTypeQueryWithTags": {
                String tagClass = (String) query.get("tagClass"), tag = (String) query.get("tag"), parent = (String) query.get("conformsTo");
                List<FileTypes.Type> found = types.find(tagClass, tag, parent);
                List<Object> result = new ArrayList<>();
                for (FileTypes.Type type : found.subList(0, (int) Math.min(found.size(), (Long) query.get("limit")))) {
                    result.add(createType(type));
                }
                return result.isEmpty() ? Collections.singletonList(createDynamicType(FileTypes.createDynamic(tagClass, tag, parent))) : result;
            }
            case "_UTTypeQueryWithIdentifier": {
                String identifier = (String) query.get("identifier");
                FileTypes.Type type = types.get(identifier);
                return FileTypes.isDynamic(identifier) ? Collections.singletonList(createDynamicType(identifier)) :
                        type == null ? Collections.emptyList() : Collections.singletonList(createType(type));
            }
            default:
                return null;
        }
    }

    private Map<String, Object> createType(String className, String identifier) {
        Map<String, Object> type = createObject(className);
        type.put("UTTypeIdentifier", identifier);
        type.put("pedigree", TypeRecords.createSet(types.getPedigree(identifier)));
        return type;
    }

    private Map<String, Object> createDynamicType(String identifier) {
        return createType("_UTDynamicType", identifier);
    }

    private Map<String, Object> createType(FileTypes.Type declared) {
        Map<String, Object> type = createType("_UTDeclaredType", declared.getIdentifier());
        type.put("flags", declared.getFlags());
        type.put("unit", 0);
        type.put("UTTypeVersion", declared.getVersion());
        type.put("UTTypeDescription", declared.getDescription());
        type.put("localizedDescription", declared.getDescription());
        type.put("localizedDescriptionDictionary", declared.getDescription() == null ? null :
                createDictionary(Collections.singletonMap("LSDefaultLocalizedValue", declared.getDescription()))); // since iOS 13 the only one that counts
        type.put("declaringBundleBookmark", null);
        type.put("declaringBundleURL", createURL("file://" + declared.getBundle() + "/"));
        type.put("kernelExtensionName", null);
        Map<String, Object> tags = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : declared.getTags().entrySet()) {
            tags.put(entry.getKey(), createArray(entry.getValue().toArray()));
        }
        type.put("UTTypeTagSpecification", createDictionary(tags));
        type.put("UTTypeConformsTo", createOptionalArray(declared.getParents()));
        type.put("iconFiles", createOptionalArray(declared.getIcons()));
        type.put("parentIconURL", null);
        type.put("referenceURLString", declared.getReference());
        return type;
    }

    private static Map<String, Object> createOptionalArray(Collection<?> elements) {
        return elements.isEmpty() ? null : createArray(elements.toArray());
    }

    private List<?> getValues(List<?> keys, Map<?, ?> url) {
        if (!FileProperties.KEYS.containsAll(keys)) {
            return null;
        }
        FileProperties properties = new FileProperties(types, URI.create((String) url.get("NS.relative")).getPath(), modes);
        Map<Object, Object> values = new LinkedHashMap<>();
        for (Object key : keys) {
            Object value = properties.get((String) key);
            values.put(key, FileProperties.CONTENT_TYPE.equals(key) ? records.get((String) value) : value);
        }
        return Arrays.asList(createDictionary(values), null, null);
    }

}
