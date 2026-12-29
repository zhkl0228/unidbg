package com.github.unidbg.linux;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A namespace of the linker, which Android 7 and later have: libraries that find each other by their names. The runtime of Java makes
 * one for the libraries of an app, which see only some of those of the system. That of the system itself is null everywhere: there is
 * one for all of its modules.
 */
final class LinkerNamespace {

    static final int ISOLATED = 1;

    private final String name;
    private final boolean isolated;
    private final List<String> directories = new ArrayList<>();
    private final List<String> permittedDirectories;

    private final Map<LinkerNamespace, Set<String>> links = new LinkedHashMap<>();

    /**
     * @param libraryPath   the directories where a library is that comes without one, null for none
     * @param defaultPath   the same, for behind them
     * @param permittedPath the directories whose files may be libraries too, null for none
     */
    LinkerNamespace(String name, boolean isolated, String libraryPath, String defaultPath, String permittedPath) {
        this.name = name;
        this.isolated = isolated;
        this.directories.addAll(split(libraryPath));
        this.directories.addAll(split(defaultPath));
        this.permittedDirectories = split(permittedPath);
    }

    private static List<String> split(String path) {
        return path == null || path.isEmpty() ? new ArrayList<>() : Arrays.asList(path.split(":"));
    }

    /**
     * @param target    null for that of the system
     * @param libraries the names of those that this one gets from it
     */
    void link(LinkerNamespace target, String libraries) {
        links.computeIfAbsent(target, namespace -> new HashSet<>()).addAll(split(libraries));
    }

    List<String> getDirectories() {
        return directories;
    }

    Set<LinkerNamespace> getLinks() {
        return links.keySet();
    }

    /**
     * @param library its name
     * @return whether the libraries of this one get it from the other
     */
    boolean canUse(LinkerNamespace target, String library) {
        Set<String> libraries = links.get(target);
        return libraries != null && libraries.contains(library);
    }

    /**
     * @return whether the libraries of this one may have it by its name, or by its file
     */
    boolean canUse(LinuxModule module) {
        return module.getNamespace() == this || canUse(module.getNamespace(), module.name);
    }

    /**
     * @return whether the file may become a library of this one
     */
    boolean isAccessible(String path) {
        if (!isolated || directories.contains(path.substring(0, path.lastIndexOf('/')))) {
            return true;
        }
        for (String directory : permittedDirectories) {
            if (path.startsWith(directory + "/")) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String toString() {
        return name;
    }

}
