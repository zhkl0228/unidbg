package com.github.unidbg.ios;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.TreeMap;

/**
 * What goes with a version of iOS, a line of ios/releases.txt, and the device that has it.
 */
class SystemRelease {

    private static final NavigableMap<Integer, SystemRelease> RELEASES = read();

    /** Such as 11D257. */
    final String build;
    /** The release of Darwin. */
    final String kernel;
    final String cfNetwork;
    /** When the kernel was built and from what, the end of kern.version. */
    final String kernelBuild;
    /** hw.machine */
    final String machine;
    /** hw.model */
    final String model;

    private SystemRelease(String build, String kernel, String cfNetwork, String kernelBuild, String machine, String model) {
        this.build = build;
        this.kernel = kernel;
        this.cfNetwork = cfNetwork;
        this.kernelBuild = kernelBuild;
        this.machine = machine;
        this.model = model;
    }

    private static NavigableMap<Integer, SystemRelease> read() {
        NavigableMap<Integer, SystemRelease> releases = new TreeMap<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                Objects.requireNonNull(SystemRelease.class.getResourceAsStream("/ios/releases.txt")), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.startsWith("#")) {
                    String[] columns = line.split(" ");
                    releases.put(new SystemVersion(columns[0]).packed(), new SystemRelease(columns[1], columns[2], columns[3], "Thu May 15 23:17:54 PDT 2014; root:xnu-2423.10.71~1/RELEASE_ARM64_S5L8960X", "iPhone6,2", "N53AP"));
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return releases;
    }

    /**
     * @return of a version that is not in the list the one before it
     */
    static SystemRelease of(String systemVersion) {
        return RELEASES.floorEntry(new SystemVersion(systemVersion).packed()).getValue();
    }

    /**
     * @return that of the macOS that this runs on
     */
    static SystemRelease ofHost() {
        String version = getHostText("kern.version");
        return new SystemRelease(getHostText("kern.osversion"), getHostText("kern.osrelease"), null, version.substring(version.indexOf(": ") + 2), getHostText("hw.machine"), getHostText("hw.model"));
    }

    private static String getHostText(String name) {
        byte[] value = HostSystem.SYSCTLS.find(name).getValue();
        return new String(value, 0, value.length - 1, StandardCharsets.UTF_8);
    }

}
