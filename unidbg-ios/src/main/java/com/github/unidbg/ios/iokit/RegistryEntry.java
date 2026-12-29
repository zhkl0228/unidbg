package com.github.unidbg.ios.iokit;

import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * An object of the kernel that the registry knows: a device, or the driver of one.
 */
public final class RegistryEntry {

    private static final class Position {
        private final String name;
        private final String location; // or null
        private final RegistryEntry parent; // null for the root
        private final List<RegistryEntry> children = new ArrayList<>();

        private Position(String name, String location, RegistryEntry parent) {
            this.name = name;
            this.location = location;
            this.parent = parent;
        }
    }

    private final long id;
    private final List<String> classes; // its class, the class that one comes from, and so on
    private final NSDictionary properties;
    private final Map<Plane, Position> positions = new EnumMap<>(Plane.class);

    RegistryEntry(long id, List<String> classes, NSDictionary properties) {
        this.id = id;
        this.classes = classes;
        this.properties = properties;
    }

    void setPosition(Plane plane, String name, String location, RegistryEntry parent) {
        positions.put(plane, new Position(name, location, parent));
    }

    void addChild(Plane plane, RegistryEntry child) {
        positions.get(plane).children.add(child);
    }

    public long getId() {
        return id;
    }

    public List<String> getClasses() {
        return classes;
    }

    public NSDictionary getProperties() {
        return properties;
    }

    /**
     * @return null without such a property
     */
    public NSObject getProperty(String name) {
        return properties.get(name);
    }

    /**
     * @return whether it is in the plane, also as its root
     */
    boolean isIn(Plane plane) {
        return positions.containsKey(plane);
    }

    public String getName() {
        return getName(Plane.SERVICE);
    }

    /**
     * @param plane has a name of its own for some, null for none
     */
    public String getName(Plane plane) {
        Position position = positions.get(plane == null ? Plane.SERVICE : plane);
        return position == null ? positions.values().iterator().next().name : position.name;
    }

    /**
     * @return what tells it from others of the same name, such as an address, or null
     */
    public String getLocation(Plane plane) {
        Position position = positions.get(plane);
        return position == null ? null : position.location;
    }

    public RegistryEntry getParent(Plane plane) {
        Position position = positions.get(plane);
        return position == null ? null : position.parent;
    }

    public List<RegistryEntry> getChildren(Plane plane) {
        Position position = positions.get(plane);
        return position == null ? Collections.emptyList() : position.children;
    }

    @Override
    public String toString() {
        return classes.get(0) + " " + getName();
    }

}
