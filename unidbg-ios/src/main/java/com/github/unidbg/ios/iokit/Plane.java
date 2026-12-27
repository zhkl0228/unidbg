package com.github.unidbg.ios.iokit;

/**
 * A tree that the registry has its entries in. An entry can be in more than one.
 */
public enum Plane {

    SERVICE("IOService"),
    DEVICE_TREE("IODeviceTree");

    private final String name;

    Plane(String name) {
        this.name = name;
    }

    public String getName() {
        return name;
    }

    /**
     * @return null when there is none of the name, or when no property list tells of it
     */
    public static Plane of(String name) {
        for (Plane plane : values()) {
            if (plane.name.equals(name)) {
                return plane;
            }
        }
        return null;
    }

}
