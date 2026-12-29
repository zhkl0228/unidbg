package com.github.unidbg.art;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * What a device works out from the files of its modules when it starts.
 */
final class SystemConfiguration {

    private static final String RUNTIME_MODULE = "com.android.art";
    private static final int BOOT_CLASS_PATH = 1;

    private final File directory;
    private final String[] modules;

    /**
     * @param directory of a {@link SystemImage}
     */
    SystemConfiguration(File directory) {
        this.directory = directory;
        this.modules = Objects.requireNonNull(new File(directory, "apex").list(), directory::toString);
        Arrays.sort(modules);
    }

    String[] getModules() {
        return modules;
    }

    private byte[] read(String path) {
        try {
            return Files.readAllBytes(new File(directory, path).toPath());
        } catch (IOException e) {
            throw new UncheckedIOException("Read " + path + " of " + directory, e);
        }
    }

    /**
     * What derive_classpath does: the classes of the runtime come first, then those of the system and of the other modules.
     *
     * @return the environment variable BOOTCLASSPATH
     */
    String getBootClassPath() {
        List<String> jars = new ArrayList<>();
        addBootClassPath("apex/" + RUNTIME_MODULE, jars);
        addBootClassPath("system", jars);
        for (String module : modules) {
            if (!RUNTIME_MODULE.equals(module)) {
                addBootClassPath("apex/" + module, jars);
            }
        }
        return String.join(":", jars);
    }

    private void addBootClassPath(String owner, List<String> jars) {
        String path = owner + "/etc/classpaths/bootclasspath.pb";
        if (!new File(directory, path).exists()) { // most of the modules have no classes for apps
            return;
        }
        for (ProtoMessage jar : new ProtoMessage(read(path)).getMessages(1)) {
            if (jar.getNumber(2) == BOOT_CLASS_PATH) { // others are for the compiler
                jars.add(jar.getString(1));
            }
        }
    }

    /**
     * What linkerconfig does: which libraries of a module an app may use, and which are for the classes of the module.
     *
     * @return /linkerconfig/apex.libraries.config.txt
     */
    byte[] getModuleLibraries() {
        Set<String> publicLibraries = new HashSet<>();
        for (String line : new String(read("system/etc/public.libraries.txt"), StandardCharsets.UTF_8).split("\n")) {
            publicLibraries.add(line.split(" ")[0]); // "nopreload" can follow
        }
        StringBuilder libraries = new StringBuilder(), jniLibraries = new StringBuilder();
        for (String module : modules) {
            ProtoMessage manifest = new ProtoMessage(read("apex/" + module + "/apex_manifest.pb"));
            List<String> provided = manifest.getStrings(7);
            provided.retainAll(publicLibraries);
            append(libraries, "public", module, provided);
            append(jniLibraries, "jni", module, manifest.getStrings(9));
        }
        return libraries.append(jniLibraries).toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * What the system gives an app too that asks for a permission, as it was one permission with that in older versions.
     */
    static final class SplitPermission {

        final String name;
        final String newPermission;
        final int targetSdk; // for the apps of versions before it

        private SplitPermission(Element element) {
            this.name = element.getAttribute("name");
            this.newPermission = ((Element) element.getElementsByTagName("new-permission").item(0)).getAttribute("name");
            this.targetSdk = element.hasAttribute("targetSdk") ? Integer.parseInt(element.getAttribute("targetSdk")) : ALL_VERSIONS;
        }

        private static final int ALL_VERSIONS = 10001;

    }

    List<SplitPermission> getSplitPermissions() {
        String path = "system/etc/permissions/platform.xml";
        try {
            Document document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new ByteArrayInputStream(read(path)));
            NodeList elements = document.getElementsByTagName("split-permission");
            return IntStream.range(0, elements.getLength()).mapToObj(i -> new SplitPermission((Element) elements.item(i))).collect(Collectors.toList());
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new IllegalStateException("Read " + path + " of " + directory, e);
        }
    }

    private static void append(StringBuilder lines, String type, String module, List<String> libraries) {
        if (!libraries.isEmpty()) {
            lines.append(type).append(' ').append(module.replace('.', '_')).append(' ').append(String.join(":", libraries)).append('\n');
        }
    }

}
