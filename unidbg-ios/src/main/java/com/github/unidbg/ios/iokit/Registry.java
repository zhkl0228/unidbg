package com.github.unidbg.ios.iokit;

import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import com.dd.plist.NSObject;
import com.dd.plist.PropertyListParser;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The registry of IOKit, which the kernel has. It is what
 * <pre>ioreg -a -l -i -w0 -p IOService</pre>
 * prints on a device, and the same for the plane IODeviceTree. Nothing changes in it.
 */
public final class Registry {

    private static final String FOLDER = "/System/Library/Frameworks/IOKit.framework/";

    /**
     * What ioreg tells of an entry besides its properties.
     */
    private static final Set<String> TOLD = new HashSet<>(Arrays.asList("IOObjectClass", "IOObjectInheritance", "IOObjectRetainCount", "IORegistryEntryChildren",
            "IORegistryEntryID", "IORegistryEntryLocation", "IORegistryEntryName", "IOServiceBusyState", "IOServiceBusyTime", "IOServiceState"));

    private final RegistryEntry root;
    private final Map<String, String> superclasses;

    /**
     * @param files gives the content of a file of the device
     */
    public Registry(Function<String, byte[]> files) {
        superclasses = new HashMap<>();
        Map<Long, RegistryEntry> entries = new HashMap<>();
        RegistryEntry root = null;
        for (Plane plane : Plane.values()) {
            String path = getPath(plane);
            RegistryEntry top;
            try {
                top = addEntry(plane, (NSDictionary) PropertyListParser.parse(files.apply(path)), null, entries);
            } catch (Exception e) {
                throw new IllegalStateException(path + " is not what ioreg -a -l -i prints", e);
            }
            if (root != null && top != root) {
                throw new IllegalStateException("The root of " + path + " has another IORegistryEntryID than that of the other plane");
            }
            root = top;
        }
        this.root = root;
    }

    Registry(RegistryEntry root, Map<String, String> superclasses) {
        this.root = root;
        this.superclasses = superclasses;
    }

    private static String getPath(Plane plane) {
        return FOLDER + plane.getName() + ".plist";
    }

    /**
     * @return whether a file of the device has a plane of the registry
     */
    public static boolean isPlane(String path) {
        return Arrays.stream(Plane.values()).anyMatch(plane -> getPath(plane).equals(path));
    }

    /**
     * @param entries by their ids: one that is in both planes is the same entry
     */
    private RegistryEntry addEntry(Plane plane, NSDictionary node, RegistryEntry parent, Map<Long, RegistryEntry> entries) {
        long id = ((NSNumber) node.get("IORegistryEntryID")).longValue();
        RegistryEntry entry = entries.computeIfAbsent(id, key -> new RegistryEntry(id, getClasses(node), new NSDictionary()));
        for (Map.Entry<String, NSObject> property : node.entrySet()) {
            if (!TOLD.contains(property.getKey())) {
                entry.getProperties().put(property.getKey(), property.getValue());
            }
        }
        if (parent != null) {
            parent.addChild(plane, entry);
        }
        if (entry.isIn(plane)) { // it has another parent too
            return entry;
        }
        NSObject location = node.get("IORegistryEntryLocation");
        entry.setPosition(plane, node.get("IORegistryEntryName").toString(), location == null ? null : location.toString(), parent);
        NSArray children = (NSArray) node.get("IORegistryEntryChildren");
        if (children != null) {
            for (NSObject child : children.getArray()) {
                addEntry(plane, (NSDictionary) child, entry, entries);
            }
        }
        return entry;
    }

    private List<String> getClasses(NSDictionary node) {
        List<String> classes = Arrays.stream(((NSArray) node.get("IOObjectInheritance")).getArray()).map(NSObject::toString).collect(Collectors.toList());
        for (int i = 1; i < classes.size(); i++) {
            superclasses.put(classes.get(i - 1), classes.get(i));
        }
        return classes;
    }

    public RegistryEntry getRoot() {
        return root;
    }

    /**
     * Knows the classes of what is in the registry.
     *
     * @return null for a class that is not known, and for one that comes from no other
     */
    public String getSuperclass(String className) {
        return superclasses.get(className);
    }

    /**
     * @param path such as IODeviceTree:/product/camera, where / is what is below the root
     * @return null when there is no such entry
     */
    public RegistryEntry findPath(String path) {
        int colon = path.indexOf(":/");
        Plane plane = colon == -1 ? null : Plane.of(path.substring(0, colon));
        if (plane == null) {
            return null;
        }
        RegistryEntry entry = root.getChildren(plane).get(0);
        String names = path.substring(colon + 2);
        if (names.isEmpty()) {
            return entry;
        }
        for (String name : names.split("/", -1)) {
            entry = entry.getChildren(plane).stream().filter(child -> isCalled(child, plane, name)).findFirst().orElse(null);
            if (entry == null) {
                return null;
            }
        }
        return entry;
    }

    /**
     * @param name in a path: arm-io or arm-io@2240000
     */
    private static boolean isCalled(RegistryEntry entry, Plane plane, String name) {
        return name.equals(entry.getName(plane)) || name.equals(getComponent(entry, plane));
    }

    private static String getComponent(RegistryEntry entry, Plane plane) {
        String location = entry.getLocation(plane);
        return location == null ? entry.getName(plane) : entry.getName(plane) + "@" + location;
    }

    /**
     * @return null for the root, and for an entry that is not in the plane
     */
    public static String getPath(RegistryEntry entry, Plane plane) {
        if (plane == null || entry.getParent(plane) == null) {
            return null;
        }
        StringBuilder path = new StringBuilder();
        for (RegistryEntry current = entry; current.getParent(plane).getParent(plane) != null; current = current.getParent(plane)) {
            path.insert(0, "/" + getComponent(current, plane));
        }
        return plane.getName() + ":" + (path.length() == 0 ? "/" : path);
    }

    /**
     * @return those above or below an entry, without itself: the next ones only, or all of them
     */
    public static List<RegistryEntry> getEntries(RegistryEntry entry, Plane plane, boolean parents, boolean recursively) {
        if (!parents) {
            Stream<RegistryEntry> entries = entry.getChildren(plane).stream();
            return (recursively ? entries.flatMap(child -> streamFrom(child, plane)) : entries).collect(Collectors.toList());
        }
        List<RegistryEntry> entries = new ArrayList<>();
        for (RegistryEntry parent = entry.getParent(plane); parent != null; parent = recursively ? parent.getParent(plane) : null) {
            entries.add(parent);
        }
        return entries;
    }

    private static Stream<RegistryEntry> streamFrom(RegistryEntry entry, Plane plane) {
        return Stream.concat(Stream.of(entry), entry.getChildren(plane).stream().flatMap(child -> streamFrom(child, plane)));
    }

    /**
     * @return the services that match, which are in the service plane
     */
    public List<RegistryEntry> findServices(NSDictionary matching) {
        return getEntries(root, Plane.SERVICE, false, true).stream().filter(entry -> matches(entry, matching)).collect(Collectors.toList());
    }

    private interface Test {
        boolean test(RegistryEntry entry, NSObject wanted);
    }

    /**
     * Keys that the kernel does not know do not matter.
     */
    public boolean matches(RegistryEntry entry, NSDictionary matching) {
        return matches(entry, matching, "IOProviderClass", (service, wanted) -> service.getClasses().contains(wanted.toString())) &&
                matches(entry, matching, "IONameMatch", Registry::hasName) &&
                matches(entry, matching, "IOPropertyMatch", Registry::hasProperties) &&
                matches(entry, matching, "IOPropertyExistsMatch", (service, wanted) -> service.getProperty(wanted.toString()) != null) &&
                matches(entry, matching, "BSD Name", (service, wanted) -> wanted.equals(service.getProperty("BSD Name"))) &&
                matches(entry, matching, "IORegistryEntryID", (service, wanted) -> service.getId() == ((NSNumber) wanted).longValue()) &&
                matches(entry, matching, "IOPathMatch", (service, wanted) -> service == findPath(wanted.toString())) &&
                matches(entry, matching, "IOLocationMatch", (service, wanted) -> wanted.toString().equals(service.getLocation(Plane.SERVICE))) &&
                matches(entry, matching, "IOParentMatch", this::hasParent);
    }

    /**
     * @return whether what the key asks for, or one of it when that is an array, is true of the entry
     */
    private static boolean matches(RegistryEntry entry, NSDictionary matching, String key, Test test) {
        NSObject wanted = matching.get(key);
        if (wanted == null) {
            return true;
        }
        List<NSObject> alternatives = wanted instanceof NSArray ? Arrays.asList(((NSArray) wanted).getArray()) : Collections.singletonList(wanted);
        return alternatives.stream().anyMatch(alternative -> test.test(entry, alternative));
    }

    /**
     * By its name, or by what the device tree says that it is.
     */
    private static boolean hasName(RegistryEntry entry, NSObject wanted) {
        String name = wanted.toString();
        return entry.getName().equals(name) || Stream.of("name", "compatible", "device_type", "model").anyMatch(key -> getStrings(entry.getProperty(key)).contains(name));
    }

    /**
     * @param value a property of the device tree: strings, each of which ends with a 0
     */
    private static List<String> getStrings(NSObject value) {
        return value instanceof NSData ? Arrays.asList(new String(((NSData) value).bytes(), StandardCharsets.UTF_8).split("\0")) : Collections.emptyList();
    }

    private static boolean hasProperties(RegistryEntry entry, NSObject wanted) {
        return ((NSDictionary) wanted).entrySet().stream().allMatch(property -> property.getValue().equals(entry.getProperty(property.getKey())));
    }

    private boolean hasParent(RegistryEntry entry, NSObject matching) {
        return getEntries(entry, Plane.SERVICE, true, true).stream().anyMatch(parent -> matches(parent, (NSDictionary) matching));
    }

}
