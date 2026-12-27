package com.github.unidbg.ios.firmware;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What the emulator reads of a system: the libraries, which all are in the first file, and their resources. There are no links
 * among them, as Windows has none for everybody.
 */
final class Selection {

    private static final String[] PATHS = {
            "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64",
            Firmware.SYSTEM_VERSION,
            "System/Library/CoreServices/MobileCoreTypes.bundle",
            "System/Library/Frameworks",
            "System/Library/Security",
            "System/Library/SystemConfiguration",
            "usr/share",
    };

    private static final String TIME_ZONES = "usr/share/zoneinfo.default";

    private final Map<String, String> sources = new LinkedHashMap<>(); // of the targets

    Selection() {
        for (String path : PATHS) {
            add(path, path);
        }
        add("private/etc", "etc");
        add(TIME_ZONES, "usr/share/zoneinfo"); // where a device looks for them: an update of them would be there
        add(TIME_ZONES, "var/db/timezone/zoneinfo");
    }

    /**
     * @param source a file or a directory of the system
     */
    void add(String source, String target) {
        sources.put(target, source);
    }

    /**
     * @return the sources by their targets
     */
    Map<String, String> getSources() {
        return Collections.unmodifiableMap(sources);
    }

    /**
     * @return where a file of the system goes, which is nowhere for most of them
     */
    List<String> getTargets(String file) {
        List<String> targets = new ArrayList<>();
        sources.forEach((target, source) -> {
            if (file.equals(source) || file.startsWith(source + "/")) {
                targets.add(target + file.substring(source.length()));
            }
        });
        return targets;
    }

}
