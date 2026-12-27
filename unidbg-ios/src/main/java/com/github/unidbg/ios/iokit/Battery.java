package com.github.unidbg.ios.iokit;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import com.dd.plist.NSObject;

import java.util.List;

/**
 * What powerd makes of the battery in the registry.
 */
public final class Battery {

    private static final int EXTERNAL = 1 << 16;
    private static final int CHARGING = 1 << 17;
    private static final int UNKNOWN_TIME = 1 << 18;
    private static final int VALID = 1 << 19;
    private static final int FULLY_CHARGED = 1 << 21;
    private static final int HAS_BATTERY = 1 << 22;
    private static final int ACTIVE_SOURCE_SHIFT = 56;

    private static final long PROVIDED_BY_AC = 1;
    private static final long PROVIDED_BY_BATTERY = 2;

    private final RegistryEntry entry; // null for a device without a battery

    public Battery(Registry registry) {
        NSDictionary matching = new NSDictionary();
        matching.put("IOProviderClass", "IOPMPowerSource");
        List<RegistryEntry> batteries = registry.findServices(matching);
        this.entry = batteries.isEmpty() ? null : batteries.get(0);
    }

    private boolean isTrue(String key) {
        NSObject value = entry.getProperty(key);
        return value != null && ((NSNumber) value).boolValue();
    }

    private int getInt(String key) {
        NSObject value = entry.getProperty(key);
        return value == null ? 0 : ((NSNumber) value).intValue();
    }

    private boolean isPlugged() {
        return isTrue("ExternalConnected");
    }

    private int getPercent() {
        return getInt("CurrentCapacity") * 100 / getInt("MaxCapacity");
    }

    private int getMinutes() {
        return getInt("TimeRemaining");
    }

    /**
     * @return a list with the battery, as IOPSCopyPowerSourcesInfo gives it
     */
    public NSArray describe() {
        if (entry == null) {
            return new NSArray(0);
        }
        boolean charging = isTrue("IsCharging");
        NSDictionary source = new NSDictionary();
        source.put("Name", "InternalBattery-0");
        source.put("Type", "InternalBattery");
        source.put("Transport Type", "Internal");
        source.put("Power Source State", isPlugged() ? "AC Power" : "Battery Power");
        source.put("Is Present", true);
        source.put("Is Charging", charging);
        if (isTrue("FullyCharged")) {
            source.put("Is Charged", true);
        }
        source.put("Current Capacity", getPercent());
        source.put("Max Capacity", 100);
        source.put("Current", getInt("Amperage"));
        source.put("Time to Empty", charging ? 0 : getMinutes());
        source.put("Time to Full Charge", charging ? getMinutes() : 0);
        return new NSArray(source);
    }

    /**
     * @return the state of com.apple.system.powersources.percent
     */
    public long getPercentState() {
        return getState() | (entry == null ? 0 : getPercent());
    }

    /**
     * @return the state of com.apple.system.powersources.timeremaining
     */
    public long getTimeState() {
        return getState() | (entry == null ? 0 : getMinutes() == 0 ? UNKNOWN_TIME : getMinutes());
    }

    private long getState() {
        if (entry == null) {
            return VALID | EXTERNAL | PROVIDED_BY_AC << ACTIVE_SOURCE_SHIFT;
        }
        int state = VALID | HAS_BATTERY;
        state |= isPlugged() ? EXTERNAL : 0;
        state |= isTrue("IsCharging") ? CHARGING : 0;
        state |= isTrue("FullyCharged") ? FULLY_CHARGED : 0;
        return state | (isPlugged() ? PROVIDED_BY_AC : PROVIDED_BY_BATTERY) << ACTIVE_SOURCE_SHIFT;
    }

}
