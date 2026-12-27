package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The SharedPreferences of an app, in the file that the system has them in: one from a phone works as well, and native code
 * finds in it what was put here.
 */
final class Preferences {

    private final BaseVM vm;
    private final String path;
    private final Map<String, Object> values = new LinkedHashMap<>();

    Preferences(BaseVM vm, String path) {
        this.vm = vm;
        this.path = path;
        byte[] data = getSyscallHandler().readFile(vm.getEmulator(), path);
        if (data != null) {
            read(data);
        }
    }

    private AndroidSyscallHandler getSyscallHandler() {
        return (AndroidSyscallHandler) vm.getEmulator().getSyscallHandler();
    }

    private static List<Element> getElements(Node parent) {
        List<Element> elements = new ArrayList<>();
        for (Node node = parent.getFirstChild(); node != null; node = node.getNextSibling()) {
            if (node instanceof Element) {
                elements.add((Element) node);
            }
        }
        return elements;
    }

    private void read(byte[] data) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            Element map = factory.newDocumentBuilder().parse(new ByteArrayInputStream(data)).getDocumentElement();
            for (Element element : getElements(map)) {
                values.put(element.getAttribute("name"), getValue(element));
            }
        } catch (ParserConfigurationException | SAXException | IOException | IllegalArgumentException e) {
            throw new IllegalStateException(path + ": " + new String(data, StandardCharsets.UTF_8), e);
        }
    }

    private static Object getValue(Element element) {
        String value = element.getAttribute("value");
        switch (element.getTagName()) {
            case "string":
                return element.getTextContent();
            case "int":
                return Integer.parseInt(value);
            case "long":
                return Long.parseLong(value);
            case "float":
                return Float.parseFloat(value);
            case "boolean":
                return Boolean.parseBoolean(value);
            case "set": {
                Set<String> set = new LinkedHashSet<>();
                for (Element string : getElements(element)) {
                    set.add(string.getTextContent());
                }
                return set;
            }
            default:
                throw new IllegalArgumentException(element.getTagName());
        }
    }

    private boolean write() {
        StringBuilder xml = new StringBuilder("<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n");
        if (values.isEmpty()) {
            xml.append("<map />\n");
        } else {
            xml.append("<map>\n");
            values.forEach((name, value) -> append(xml, name, value));
            xml.append("</map>\n");
        }
        return getSyscallHandler().writeFile(vm.getEmulator(), path, xml.toString().getBytes(StandardCharsets.UTF_8), 0660) == 0;
    }

    private static void append(StringBuilder xml, String name, Object value) {
        String attribute = " name=\"" + escape(name) + "\"";
        if (value instanceof String) {
            xml.append("    <string").append(attribute).append(">").append(escape((String) value)).append("</string>\n");
        } else if (value instanceof Set) {
            xml.append("    <set").append(attribute).append(">\n");
            for (Object string : (Set<?>) value) {
                xml.append("        <string>").append(escape((String) string)).append("</string>\n");
            }
            xml.append("    </set>\n");
        } else {
            String type = value instanceof Integer ? "int" : value.getClass().getSimpleName().toLowerCase();
            xml.append("    <").append(type).append(attribute).append(" value=\"").append(value).append("\" />\n");
        }
    }

    private static String escape(String text) {
        StringBuilder escaped = new StringBuilder();
        for (char c : text.toCharArray()) {
            switch (c) {
                case '"':
                    escaped.append("&quot;");
                    break;
                case '&':
                    escaped.append("&amp;");
                    break;
                case '<':
                    escaped.append("&lt;");
                    break;
                case '>':
                    escaped.append("&gt;");
                    break;
                default:
                    escaped.append(c < ' ' ? "&#" + (int) c + ";" : String.valueOf(c));
            }
        }
        return escaped.toString();
    }

    /**
     * @param member the method with its types, for any of the classes that have it
     */
    Object call(String signature, String member, VarArg args) {
        if ("edit()Landroid/content/SharedPreferences$Editor;".equals(member)) {
            return vm.resolveClass("android/app/SharedPreferencesImpl$EditorImpl", vm.resolveClass("android/content/SharedPreferences$Editor")).newObject(new Editor());
        }
        if ("getAll()Ljava/util/Map;".equals(member)) {
            return ProxyDvmObject.createObject(vm, new HashMap<>(values));
        }
        String key = args.method.decodeArgsShorty().length == 0 ? null : AndroidClasses.getString(args, 0);
        Object value = values.get(key);
        switch (member) {
            case "contains(Ljava/lang/String;)Z":
                return value != null;
            case "getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;":
                return value == null ? args.getObjectArg(1) : new StringObject(vm, (String) value);
            case "getStringSet(Ljava/lang/String;Ljava/util/Set;)Ljava/util/Set;":
                return value == null ? args.getObjectArg(1) : ProxyDvmObject.createObject(vm, new HashSet<>((Set<?>) value));
            case "getInt(Ljava/lang/String;I)I":
                return value == null ? args.getIntArg(1) : value;
            case "getLong(Ljava/lang/String;J)J":
                return value == null ? args.getLongArg(1) : value;
            case "getFloat(Ljava/lang/String;F)F":
                return value == null ? args.getFloatArg(1) : value;
            case "getBoolean(Ljava/lang/String;Z)Z":
                return value == null ? args.getIntArg(1) != 0 : value;
            default:
                throw new UnsupportedOperationException(signature);
        }
    }

    /**
     * What it is told counts from commit or apply on.
     */
    final class Editor {

        private final Map<String, Object> changes = new LinkedHashMap<>(); // null for one that is removed
        private boolean clear;

        private boolean commit() {
            if (clear) {
                values.clear();
            }
            changes.forEach((key, value) -> {
                if (value == null) {
                    values.remove(key);
                } else {
                    values.put(key, value);
                }
            });
            clear = false;
            changes.clear();
            return write();
        }

        Object call(DvmObject<?> object, String signature, String member, VarArg args) {
            switch (member) {
                case "commit()Z":
                    return commit();
                case "apply()V":
                    commit();
                    return null;
                case "clear()Landroid/content/SharedPreferences$Editor;":
                    clear = true;
                    return object;
            }
            String key = args.method.decodeArgsShorty().length == 0 ? null : AndroidClasses.getString(args, 0);
            switch (member) {
                case "remove(Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;":
                    changes.put(key, null);
                    return object;
                case "putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;":
                    changes.put(key, AndroidClasses.getString(args, 1));
                    return object;
                case "putStringSet(Ljava/lang/String;Ljava/util/Set;)Landroid/content/SharedPreferences$Editor;": {
                    DvmObject<?> set = args.getObjectArg(1);
                    changes.put(key, set == null ? null : new LinkedHashSet<>((Set<?>) set.getValue()));
                    return object;
                }
                case "putInt(Ljava/lang/String;I)Landroid/content/SharedPreferences$Editor;":
                    changes.put(key, args.getIntArg(1));
                    return object;
                case "putLong(Ljava/lang/String;J)Landroid/content/SharedPreferences$Editor;":
                    changes.put(key, args.getLongArg(1));
                    return object;
                case "putFloat(Ljava/lang/String;F)Landroid/content/SharedPreferences$Editor;":
                    changes.put(key, args.getFloatArg(1));
                    return object;
                case "putBoolean(Ljava/lang/String;Z)Landroid/content/SharedPreferences$Editor;":
                    changes.put(key, args.getIntArg(1) != 0);
                    return object;
                default:
                    throw new UnsupportedOperationException(signature);
            }
        }

    }

}
