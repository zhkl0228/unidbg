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
 * What goes with a version of iOS, a line of ios/releases.txt.
 */
class SystemRelease {

    private static final NavigableMap<Integer, SystemRelease> RELEASES = read();

    /** Such as 11D257. */
    final String build;
    /** The release of Darwin. */
    final String kernel;
    final String cfNetwork;

    private SystemRelease(String build, String kernel, String cfNetwork) {
        this.build = build;
        this.kernel = kernel;
        this.cfNetwork = cfNetwork;
    }

    private static NavigableMap<Integer, SystemRelease> read() {
        NavigableMap<Integer, SystemRelease> releases = new TreeMap<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                Objects.requireNonNull(SystemRelease.class.getResourceAsStream("/ios/releases.txt")), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.startsWith("#")) {
                    String[] columns = line.split(" ");
                    releases.put(new SystemVersion(columns[0]).packed(), new SystemRelease(columns[1], columns[2], columns[3]));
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

}
