package com.github.unidbg.ios.mach;

import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import com.dd.plist.NSObject;
import com.dd.plist.NSString;
import com.github.unidbg.ios.iokit.BinaryProperties;
import com.github.unidbg.ios.iokit.IOReturn;
import com.github.unidbg.ios.iokit.Plane;
import com.github.unidbg.ios.iokit.Registry;
import com.github.unidbg.ios.iokit.RegistryEntry;
import com.github.unidbg.ios.iokit.XmlProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * The part of the kernel that the IOKit of a firmware talks to, IOUserClient.cpp: the port for the registry, and one for each
 * object that the process has a name of. The messages are those of device/device.defs. Those of iOS 7 have properties as
 * XML, and a short dictionary to look for as a string; later ones have all of it binary. Nothing changes in the registry, no driver
 * but the {@link KeyStore} lets anybody open it, and no notification ever comes.
 */
public final class IOKitServer implements MachService, IOReturn, Mach {

    private static final Logger log = LoggerFactory.getLogger(IOKitServer.class);

    public static final String PORT_NAME = "IO master";

    private static final int SERVER_VERSION = 20150715;

    private static final int kIORegistryIterateRecursively = 0x1;
    private static final int kIORegistryIterateParents = 0x2;

    private static final String PROPERTY_KEYS = "IORegistryEntryPropertyKeys"; // asks for the names of all properties
    private static final int INBAND_SIZE = 0x1000; // of io_struct_inband_t and io_string_inband_t

    private final Supplier<Registry> reader;
    private Registry registry;
    private final Map<RegistryEntry, MachPort> entries = new HashMap<>();

    /**
     * @param reader reads the registry, which takes its time, for the first one who asks
     */
    public IOKitServer(Supplier<Registry> reader) {
        this.reader = reader;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        if (request.id == 2877) { // io_server_version
            return request.createReply(KERN_SUCCESS, SERVER_VERSION, 0);
        }
        if (registry == null) {
            registry = reader.get();
        }
        ByteBuffer arguments = request.getArguments();
        switch (request.id) {
            case 2804: // io_service_get_matching_services
                return request.createReply(getServices(readString(arguments)));
            case 2806: { // io_registry_create_iterator
                Plane plane = Plane.of(MachMessage.readString(arguments));
                return plane == null ? request.createReply(kIOReturnBadArgument) : request.createReply(iterate(registry.getRoot(), plane, arguments.getInt()));
            }
            case 2809: { // io_registry_entry_from_path
                String path = MachMessage.readString(arguments);
                RegistryEntry entry = registry.findPath(path);
                log.debug("io_registry_entry_from_path path={}, entry={}", path, entry);
                return request.createReply(getRight(entry));
            }
            case 2827: // io_registry_get_root_entry
                return request.createReply(getRight(registry.getRoot()));
            case 2857: // io_service_get_matching_services_ool
                return request.createReply(getServices(request.getMemory(0)), KERN_SUCCESS);
            case 2860: { // io_object_get_superclass
                String superclass = registry.getSuperclass(MachMessage.readString(arguments));
                return superclass == null ? request.createReply(kIOReturnNotFound) : createReply(request, superclass);
            }
            case 2868: // io_service_add_notification
                return request.createReply(notify(MachMessage.readString(arguments), readString(arguments), request.getRight(0)));
            case 2870: // io_service_add_notification_ool
                return request.createReply(notify(MachMessage.readString(arguments), request.getMemory(0), request.getRight(1)), KERN_SUCCESS);
            case 2873: { // io_service_get_matching_service
                RegistryEntry service = findService(readString(arguments));
                return service == null ? request.createReply(kIOReturnNotFound) : request.createReply(getRight(service));
            }
            case 2874: { // io_service_get_matching_service_ool
                RegistryEntry service = findService(request.getMemory(0));
                return request.createReply(getRight(service), service == null ? kIOReturnNotFound : KERN_SUCCESS);
            }
            case 2880: { // io_service_get_matching_service_bin
                RegistryEntry service = findService(readData(arguments));
                return service == null ? request.createReply(kIOReturnNotFound) : request.createReply(getRight(service));
            }
            case 2881: // io_service_get_matching_services_bin
                return request.createReply(getServices(readData(arguments)));
            case 2884: // io_service_add_notification_bin
                return request.createReply(notify(MachMessage.readString(arguments), readData(arguments), request.getRight(0)));
            case 2886: { // io_registry_entry_from_path_ool
                String path = MachMessage.readString(arguments);
                RegistryEntry entry = registry.findPath(path.isEmpty() ? request.getString(0).replace("\0", "") : path);
                return request.createReply(getRight(entry), entry == null ? kIOReturnNotFound : KERN_SUCCESS);
            }
            default:
                throw createException(request, "the registry");
        }
    }

    static UnsupportedOperationException createException(MachMessage request, Object target) {
        return new UnsupportedOperationException("Unknown request for " + target + ": " + request + ", body=" + Arrays.toString(request.getBody()));
    }

    private static byte[] readString(ByteBuffer arguments) {
        return MachMessage.readString(arguments).getBytes(StandardCharsets.UTF_8);
    }

    static byte[] readData(ByteBuffer arguments) {
        byte[] data = new byte[arguments.getInt()];
        arguments.get(data);
        arguments.position((arguments.position() + 3) & -4);
        return data;
    }

    private static void putText(ByteBuffer buffer, byte[] text) {
        buffer.putInt(0).putInt(text.length).put(text);
    }

    /**
     * @return with the 0 at its end
     */
    private static byte[] getText(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return Arrays.copyOf(bytes, bytes.length + 1);
    }

    static int align(int size) {
        return (size + 3) & -4;
    }

    /**
     * The reply of a routine that gives a string.
     */
    private static MachMessage createReply(MachMessage request, String value) {
        byte[] text = getText(value);
        ByteBuffer body = MachMessage.putNdr(MachMessage.allocate(MachMessage.NDR_SIZE + 12 + align(text.length))).putInt(KERN_SUCCESS);
        putText(body, text);
        return request.createReply(false, body.array(), Collections.emptyList());
    }

    private static final int GET_PROPERTIES_BIN = 2878, GET_PROPERTY_BIN = 2879; // io_registry_entry_get_properties_bin and that for one
    private static final int GET_PROPERTIES_BIN_BUF = 2888, GET_PROPERTY_BIN_BUF = 2889; // since iOS 13

    private static MachMessage createReply(MachMessage request, NSObject properties) {
        byte[] content = BinaryProperties.write(properties);
        if (request.id == GET_PROPERTIES_BIN_BUF || request.id == GET_PROPERTY_BIN_BUF) {
            return request.createReply(new byte[][]{content}, 0, 0, content.length); // nothing in the buffer of the client, as when it is too small
        }
        return createReply(request, content);
    }

    private static MachMessage createXmlReply(MachMessage request, NSObject properties) {
        return properties == null ? request.createReply(kIOReturnNotFound) : createReply(request, XmlProperties.write(properties));
    }

    private static MachMessage createReply(MachMessage request, byte[] properties) {
        return request.createReply(new byte[][]{properties}, properties.length);
    }

    private static NSDictionary readMatching(byte[] matching) {
        return (NSDictionary) (matching[0] == '<' ? XmlProperties.read(matching) : BinaryProperties.read(matching));
    }

    /**
     * An entry has the same port each time.
     *
     * @return MACH_PORT_NULL without an entry
     */
    private PortRight getRight(RegistryEntry entry) {
        return entry == null ? getNoRight() : entries.computeIfAbsent(entry, key -> new MachPort(key.toString(), new EntryObject(key))).makeSend();
    }

    private static PortRight getNoRight() {
        return PortRight.createInvalid(MACH_MSG_TYPE_MAKE_SEND, MACH_PORT_NULL);
    }

    private PortRight iterate(List<RegistryEntry> entries) {
        return new MachPort("IOUserIterator", new IteratorObject(entries, "IOUserIterator", "OSIterator")).makeSend();
    }

    private PortRight iterate(RegistryEntry entry, Plane plane, int options) {
        return iterate(getEntries(entry, plane, options));
    }

    private static List<RegistryEntry> getEntries(RegistryEntry entry, Plane plane, int options) {
        return Registry.getEntries(entry, plane, (options & kIORegistryIterateParents) != 0, (options & kIORegistryIterateRecursively) != 0);
    }

    private List<RegistryEntry> findServices(byte[] matching) {
        NSDictionary dictionary = readMatching(matching);
        List<RegistryEntry> services = registry.findServices(dictionary);
        if (log.isDebugEnabled()) {
            log.debug("findServices matching={}, services={}", dictionary.toXMLPropertyList(), services);
        }
        return services;
    }

    private RegistryEntry findService(byte[] matching) {
        return findServices(matching).stream().findFirst().orElse(null);
    }

    private PortRight getServices(byte[] matching) {
        List<RegistryEntry> services = findServices(matching);
        return services.isEmpty() ? getNoRight() : iterate(services);
    }

    /**
     * @param type of the notification: the ones that there are already count for all but those of what goes away
     */
    private PortRight notify(String type, byte[] matching, PortRight wakePort) {
        List<RegistryEntry> services;
        switch (type) {
            case "IOServicePublish":
            case "IOServiceFirstPublish":
            case "IOServiceMatched":
            case "IOServiceFirstMatch":
                services = findServices(matching);
                break;
            case "IOServiceTerminate":
            case "IOServiceWillTerminate":
                services = Collections.emptyList();
                break;
            default:
                throw new UnsupportedOperationException("type=" + type);
        }
        return createNotification("IOServiceUserNotification", services, wakePort);
    }

    private PortRight createNotification(String className, List<RegistryEntry> services, PortRight wakePort) {
        MachService notification = new IteratorObject(services, className, "IOUserNotification", "OSIterator") {
            @Override
            public void close() {
                wakePort.release();
            }
        };
        return new MachPort(className, notification).makeSend();
    }

    /**
     * What an io_object_t is a name of.
     */
    abstract static class KernelObject implements MachService {

        private final List<String> classes;

        KernelObject(List<String> classes) {
            this.classes = classes;
        }

        @Override
        public MachMessage handle(MachMessage request) {
            switch (request.id) {
                case 2800: // io_object_get_class
                    return createReply(request, classes.get(0));
                case 2801: { // io_object_conforms_to
                    String name = MachMessage.readString(request.getArguments());
                    return request.createReply(KERN_SUCCESS, name.equals("OSObject") || classes.contains(name) ? 1 : 0);
                }
                case 2830: // io_object_get_retain_count
                    return request.createReply(KERN_SUCCESS, 1);
                default:
                    return handleOther(request);
            }
        }

        abstract MachMessage handleOther(MachMessage request);

    }

    private class IteratorObject extends KernelObject {

        private final List<RegistryEntry> entries;
        private int next;

        IteratorObject(List<RegistryEntry> entries, String... classes) {
            super(Arrays.asList(classes));
            this.entries = entries;
        }

        @Override
        MachMessage handleOther(MachMessage request) {
            switch (request.id) {
                case 2802: // io_iterator_next
                    return next == entries.size() ? request.createReply(kIOReturnNoDevice) : request.createReply(getRight(entries.get(next++)));
                case 2803: // io_iterator_reset
                    next = 0;
                    return request.createReply(KERN_SUCCESS);
                case 2834: // io_iterator_is_valid
                    return request.createReply(KERN_SUCCESS, 1);
                case 2807: // io_registry_iterator_enter_entry
                case 2808: // io_registry_iterator_exit_entry
                    throw createException(request, "an iterator");
                default: // the others are for entries and connections
                    request.releaseDescriptors();
                    return request.createReply(kIOReturnBadArgument);
            }
        }
    }

    private class EntryObject extends KernelObject {

        private final RegistryEntry entry;

        EntryObject(RegistryEntry entry) {
            super(entry.getClasses());
            this.entry = entry;
        }

        @Override
        MachMessage handleOther(MachMessage request) {
            ByteBuffer arguments = request.getArguments();
            switch (request.id) {
                case 2805: // io_registry_entry_get_property
                    return createXmlReply(request, entry.getProperty(MachMessage.readString(arguments)));
                case 2810: // io_registry_entry_get_name
                    return createReply(request, entry.getName());
                case 2811: // io_registry_entry_get_properties
                    return createXmlReply(request, entry.getProperties());
                case 2812: // io_registry_entry_get_property_bytes
                    return getPropertyBytes(request, MachMessage.readString(arguments), arguments.getInt());
                case 2813: // io_registry_entry_get_child_iterator
                    return iterateNext(request, MachMessage.readString(arguments), 0);
                case 2814: // io_registry_entry_get_parent_iterator
                    return iterateNext(request, MachMessage.readString(arguments), kIORegistryIterateParents);
                case 2826: { // io_registry_entry_get_path
                    String path = Registry.getPath(entry, Plane.of(MachMessage.readString(arguments)));
                    return path == null ? request.createReply(kIOReturnBadArgument) : createReply(request, path);
                }
                case 2828: // io_registry_entry_set_properties
                case 2842: // io_service_request_probe
                    return request.createReply(KERN_SUCCESS, kIOReturnUnsupported);
                case 2829: { // io_registry_entry_in_plane
                    Plane plane = Plane.of(MachMessage.readString(arguments));
                    boolean inPlane = plane == null ? Arrays.stream(Plane.values()).anyMatch(this::isBelow) : isBelow(plane);
                    return request.createReply(KERN_SUCCESS, inPlane ? 1 : 0);
                }
                case 2831: // io_service_get_busy_state
                    return request.createReply(KERN_SUCCESS, 0);
                case 2832: // io_service_wait_quiet
                    return request.createReply(KERN_SUCCESS);
                case 2833: { // io_registry_entry_create_iterator
                    Plane plane = Plane.of(MachMessage.readString(arguments));
                    return plane == null ? request.createReply(kIOReturnBadArgument) : request.createReply(iterate(entry, plane, arguments.getInt()));
                }
                case 2843: // io_registry_entry_get_name_in_plane
                    return createReply(request, entry.getName(Plane.of(MachMessage.readString(arguments))));
                case 2844: // io_service_match_property_table
                    return request.createReply(KERN_SUCCESS, matches(readString(arguments)));
                case 2854: { // io_registry_entry_get_location_in_plane
                    Plane plane = Plane.of(MachMessage.readString(arguments));
                    String location = entry.getLocation(plane == null ? Plane.SERVICE : plane);
                    return location == null ? request.createReply(kIOReturnNotFound) : createReply(request, location);
                }
                case 2855: { // io_registry_entry_get_property_recursively
                    Plane plane = Plane.of(MachMessage.readString(arguments));
                    return createXmlReply(request, findProperty(plane, MachMessage.readString(arguments), arguments.getInt()));
                }
                case 2858: // io_service_match_property_table_ool
                    return request.createReply(KERN_SUCCESS, KERN_SUCCESS, matches(request.getMemory(0)));
                case 2862: // io_service_open_extended
                    request.releaseDescriptors();
                    if (entry.getClasses().contains(KeyStore.DRIVER)) {
                        return request.createReply(new MachPort(KeyStore.DRIVER, new KeyStore()).makeSend(), KERN_SUCCESS);
                    }
                    log.info("Nobody can open {}", entry);
                    return request.createReply(getNoRight(), kIOReturnUnsupported);
                case 2869: // io_service_add_interest_notification
                    return request.createReply(createNotification("IOServiceMessageUserNotification", Collections.emptyList(), request.getRight(0)));
                case 2871: // io_registry_entry_get_registry_entry_id
                    return request.createReply(KERN_SUCCESS, (int) entry.getId(), (int) (entry.getId() >> 32));
                case GET_PROPERTIES_BIN:
                case GET_PROPERTIES_BIN_BUF:
                    return createReply(request, entry.getProperties());
                case GET_PROPERTY_BIN:
                case GET_PROPERTY_BIN_BUF: {
                    Plane plane = Plane.of(MachMessage.readString(arguments));
                    NSObject property = findProperty(plane, MachMessage.readString(arguments), arguments.getInt());
                    return property == null ? request.createReply(kIOReturnNotFound) : createReply(request, property);
                }
                case 2882: // io_service_match_property_table_bin
                    return request.createReply(KERN_SUCCESS, matches(readData(arguments)));
                case 2885: { // io_registry_entry_get_path_ool
                    String path = Registry.getPath(entry, Plane.of(MachMessage.readString(arguments)));
                    return path == null ? request.createReply(kIOReturnUnsupported) : createPathReply(request, path);
                }
                case 2802: // io_iterator_next
                case 2803: // io_iterator_reset
                case 2807: // io_registry_iterator_enter_entry
                case 2808: // io_registry_iterator_exit_entry
                case 2816: // io_service_close
                case 2817: // io_connect_get_service
                case 2834: // io_iterator_is_valid
                case 2865: // io_connect_method
                    return request.createReply(kIOReturnBadArgument); // they are for iterators and connections
                default:
                    throw createException(request, entry);
            }
        }

        private boolean isBelow(Plane plane) {
            return entry.getParent(plane) != null;
        }

        private MachMessage iterateNext(MachMessage request, String planeName, int options) {
            Plane plane = Plane.of(planeName);
            return request.createReply(plane == null ? getNoRight() : iterate(entry, plane, options));
        }

        private int matches(byte[] matching) {
            return registry.matches(entry, readMatching(matching)) ? 1 : 0;
        }

        private NSObject findProperty(Plane plane, String name, int options) {
            NSObject property = PROPERTY_KEYS.equals(name) ? NSObject.fromJavaObject(entry.getProperties().allKeys()) : entry.getProperty(name);
            if (property == null && plane != null && (options & kIORegistryIterateRecursively) != 0) {
                property = getEntries(entry, plane, options).stream().map(other -> other.getProperty(name)).filter(Objects::nonNull).findFirst().orElse(null);
            }
            log.debug("findProperty entry={}, name={}, plane={}, options=0x{}, property={}", entry, name, plane, Integer.toHexString(options), property);
            return property;
        }

        private MachMessage getPropertyBytes(MachMessage request, String name, int size) {
            NSObject property = entry.getProperty(name);
            if (property == null) {
                return request.createReply(kIOReturnNoResources);
            }
            if (property instanceof NSDictionary || property instanceof NSArray) {
                return request.createReply(kIOReturnBadArgument);
            }
            byte[] bytes = getBytes(property);
            if (bytes.length > size) {
                return request.createReply(kIOReturnIPCError);
            }
            ByteBuffer body = MachMessage.putNdr(MachMessage.allocate(MachMessage.NDR_SIZE + 8 + align(bytes.length)));
            body.putInt(KERN_SUCCESS).putInt(bytes.length).put(bytes);
            return request.createReply(false, body.array(), Collections.emptyList());
        }

        private byte[] getBytes(NSObject property) {
            if (property instanceof NSData) {
                return ((NSData) property).bytes();
            }
            if (property instanceof NSString) {
                return getText(property.toString());
            }
            NSNumber number = (NSNumber) property;
            if (number.isBoolean()) {
                return getText(number.boolValue() ? "Yes" : "No");
            }
            byte[] bytes = MachMessage.allocate(8).putLong(number.longValue()).array();
            return Arrays.copyOf(bytes, BinaryProperties.getBits(number.longValue()) / 8);
        }

        /**
         * A long path goes with the message as memory.
         */
        private MachMessage createPathReply(MachMessage request, String path) {
            byte[] text = getText(path);
            byte[] memory = text.length > INBAND_SIZE ? text : new byte[0];
            byte[] inband = text.length > INBAND_SIZE ? new byte[1] : text;
            int descriptorsSize = 4 + MessageDescriptor.Memory.SIZE;
            ByteBuffer body = MachMessage.allocate(descriptorsSize + MachMessage.NDR_SIZE + 12 + align(inband.length));
            body.putInt(0, 1).position(descriptorsSize);
            putText(MachMessage.putNdr(body), inband);
            body.position(align(body.position()));
            body.putInt(memory.length);
            return request.createReply(true, body.array(), Collections.singletonList(new MessageDescriptor.Memory(4, memory, MACH_MSG_VIRTUAL_COPY)));
        }
    }

}
