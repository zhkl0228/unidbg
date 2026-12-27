package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.android.dvm.api.AssetManager;
import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.linux.android.dvm.apk.ApkResources;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.IntArray;

import java.io.ByteArrayInputStream;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

/**
 * What the AssetManager and the Resources of the app give, from its APK and the splits. The language is that of the host, as
 * for Locale.getDefault, and what depends on the screen is not known.
 */
final class AppResources {

    static final String ASSET_STREAM = "android/content/res/AssetManager$AssetInputStream";

    private static final String SYSTEM_PACKAGE = "android";

    private final BaseVM vm;
    private final ApkResources resources;

    AppResources(BaseVM vm) {
        this.vm = vm;
        int sdk = ((AndroidSyscallHandler) vm.getEmulator().getSyscallHandler()).getSdk();
        this.resources = new ApkResources(vm.getApks(), Locale.getDefault(), sdk);
    }

    private static DvmObject<?> newStream(BaseVM vm, byte[] data) {
        return vm.resolveClass(ASSET_STREAM, vm.resolveClass("java/io/InputStream")).newObject(new ByteArrayInputStream(data));
    }

    static Object callAssets(BaseVM vm, String signature, String member, VarArg args) {
        switch (member) {
            case "open(Ljava/lang/String;)Ljava/io/InputStream;":
            case "open(Ljava/lang/String;I)Ljava/io/InputStream;": {
                String name = AndroidClasses.getString(args, 0);
                byte[] data = vm.openAsset(name);
                return data == null ? AndroidClasses.throwException(vm, "java/io/FileNotFoundException", name) : newStream(vm, data);
            }
            case "list(Ljava/lang/String;)[Ljava/lang/String;": {
                AndroidClasses.requirePackage(vm, signature);
                String directory = AndroidClasses.getString(args, 0);
                Set<String> names = new TreeSet<>();
                for (Apk apk : vm.getApks()) {
                    names.addAll(apk.list(directory.isEmpty() ? "assets" : "assets/" + directory));
                }
                return ArrayObject.newStringArray(vm, names.toArray(new String[0]));
            }
            case "close()V": // Resources goes on with it
                return null;
            default:
                throw new UnsupportedOperationException(signature);
        }
    }

    private Object notFound(String message) {
        return AndroidClasses.throwException(vm, "android/content/res/Resources$NotFoundException", message);
    }

    private static String toHex(int value) {
        return "#0x" + Integer.toHexString(value);
    }

    /**
     * @param member a method of Resources, some of which a Context has as well
     */
    Object call(String signature, String member, VarArg args) {
        switch (member) {
            case "getAssets()Landroid/content/res/AssetManager;":
                return new AssetManager(vm, signature);
            case "getIdentifier(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I":
                return getIdentifier(signature, AndroidClasses.getString(args, 0), AndroidClasses.getString(args, 1), AndroidClasses.getString(args, 2));
        }
        if (!member.contains("(I)")) {
            throw new UnsupportedOperationException(signature);
        }
        int id = args.getIntArg(0);
        switch (member) {
            case "getString(I)Ljava/lang/String;":
            case "getText(I)Ljava/lang/CharSequence;": {
                ApkResources.Value value = resources.getValue(id);
                String text = value == null ? null : value.getText();
                if (text == null) {
                    return notFound("String resource ID " + toHex(id));
                }
                if (value.isStyled() && member.startsWith("getText")) {
                    throw new UnsupportedOperationException(signature + " of " + toHex(id) + ", which has a style: " + text);
                }
                return new StringObject(vm, text);
            }
            case "getInteger(I)I":
                return getInt(id);
            case "getColor(I)I": {
                ApkResources.Value value = resources.getValue(id);
                if (value != null && value.type == ApkResources.TYPE_STRING) { // colors for the states of a view
                    throw new UnsupportedOperationException(signature + " of " + toHex(id) + ", which is " + value.getText());
                }
                return getInt(id);
            }
            case "getBoolean(I)Z":
                return getInt(id) != 0;
            case "getStringArray(I)[Ljava/lang/String;": {
                List<ApkResources.Value> values = resources.getArray(id);
                return values == null ? notFound("String array resource ID " + toHex(id)) :
                        ArrayObject.newStringArray(vm, values.stream().map(ApkResources.Value::getText).toArray(String[]::new));
            }
            case "getIntArray(I)[I": {
                List<ApkResources.Value> values = resources.getArray(id);
                return values == null ? notFound("Int array resource ID " + toHex(id)) : new IntArray(vm, values.stream().mapToInt(value -> value.data).toArray());
            }
            case "openRawResource(I)Ljava/io/InputStream;": {
                ApkResources.Value value = resources.getValue(id);
                if (value == null) {
                    return notFound("Resource ID " + toHex(id));
                }
                String path = value.type == ApkResources.TYPE_STRING ? value.getText() : null;
                byte[] data = path == null ? null : value.getFileData();
                return data == null ? notFound("File " + (path == null ? "(null)" : path) + " from resource ID " + toHex(id)) : newStream(vm, data);
            }
            case "getResourceName(I)Ljava/lang/String;":
            case "getResourcePackageName(I)Ljava/lang/String;":
            case "getResourceTypeName(I)Ljava/lang/String;":
            case "getResourceEntryName(I)Ljava/lang/String;": {
                String name = resources.getName(id);
                return name == null ? notFound("Unable to find resource ID " + toHex(id)) : new StringObject(vm, getPart(member, name));
            }
            default:
                throw new UnsupportedOperationException(signature);
        }
    }

    /**
     * @param name such as <code>com.example.app:string/app_name</code>
     */
    private static String getPart(String member, String name) {
        int colon = name.indexOf(':'), slash = name.indexOf('/');
        switch (member.substring(0, member.indexOf('('))) {
            case "getResourcePackageName":
                return name.substring(0, colon);
            case "getResourceTypeName":
                return name.substring(colon + 1, slash);
            case "getResourceEntryName":
                return name.substring(slash + 1);
            default:
                return name;
        }
    }

    /**
     * @return 0 when it is no number, for which an exception is pending then
     */
    private int getInt(int id) {
        ApkResources.Value value = resources.getValue(id);
        if (value == null) {
            notFound("Resource ID " + toHex(id));
        } else if (!value.isInt()) {
            notFound("Resource ID " + toHex(id) + " type " + toHex(value.type) + " is not valid");
        } else {
            return value.data;
        }
        return 0;
    }

    /**
     * @param name may have the type and the package too, as <code>com.example.app:string/app_name</code>, or be the number
     */
    private int getIdentifier(String signature, String name, String type, String packageName) {
        if (name.chars().allMatch(Character::isDigit)) {
            return Integer.parseInt(name);
        }
        int colon = name.indexOf(':'), slash = name.indexOf('/');
        if (colon != -1) {
            packageName = name.substring(0, colon);
        }
        if (slash != -1) {
            type = name.substring(colon + 1, slash);
        }
        if (SYSTEM_PACKAGE.equals(packageName)) {
            throw new UnsupportedOperationException(signature + " of " + name + " in the system");
        }
        return resources.getIdentifier(name.substring(Math.max(colon, slash) + 1), type, packageName);
    }

}
