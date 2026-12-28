package com.github.unidbg.ios.mach;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What an app shows: one scene as large as the screen. It is described with objects of FrontBoardServices in the way that
 * BaseBoard puts them into an XPC message.
 */
final class Scene {

    private static final String CODED_CLASS = "bsx_class";
    private static final int CLASS = 1; // the setting of any scene
    static final long PORTRAIT = 1;
    private static final long ACTIVATE = 1; // what the app does with its scene
    private static final long ENCODED = 2, PLAIN = 3, ARCHIVED = 4; // how a setting is written, which it tells since iOS 15
    private static final long WITH_CLASS = 1, PROPERTY_LIST = 2; // the only two since iOS 18
    private static final String SECURE_CLASS = "__BSXPCSecureClass", SECURE_VALUE = "__BSXPCSecureValue";

    /** The settings of any scene that this one has, which are known by their names since iOS 17. */
    private static final String DISPLAY = "displayConfiguration", FRAME = "frame", LEVEL = "level", ORIENTATION = "interfaceOrientation", FOREGROUND = "foreground";

    private final int systemVersion;

    Scene(int systemVersion) {
        this.systemVersion = systemVersion;
    }

    Map<String, Object> createObject(String className) {
        Map<String, Object> object = new LinkedHashMap<>();
        object.put(systemVersion < 13 ? "bs_encodedObjectClassName" : systemVersion < 26 ? "bs_class" : CODED_CLASS, className);
        return object;
    }

    /**
     * An object that is read with a coder since iOS 14, unlike the others until iOS 18.
     */
    Map<String, Object> createCodedObject(String className) {
        if (systemVersion < 14) {
            return createObject(className);
        }
        Map<String, Object> object = new LinkedHashMap<>();
        object.put(CODED_CLASS, className);
        return object;
    }

    /**
     * How the scene is created until iOS 12.
     */
    Map<String, Object> createEvent(String sceneId) {
        Map<String, Object> scene = createObject("FBSWorkspaceCreateSceneEvent");
        scene.put("sceneID", sceneId);
        if (systemVersion < 11) {
            scene.put("display", createDisplay());
        }
        scene.put("settings", createSettings());
        scene.put("clientSettings", createClientSettings());
        scene.put("transitionContext", createTransitionContext());
        if (systemVersion >= 10) {
            scene.put("specClass", "UIApplicationSceneSpecification");
        }
        return scene;
    }

    /**
     * How the scene is created since iOS 13.
     */
    Map<String, Object> createParameters() {
        Map<String, Object> parameters = createObject("FBSMutableSceneParameters");
        parameters.put("specification", "UIApplicationSceneSpecification");
        parameters.put("settings", createSettings());
        if (systemVersion < 17) { // nothing that is as it is by default is sent since
            parameters.put("clientSettings", createClientSettings());
        }
        return parameters;
    }

    /**
     * How the scene is named since iOS 16: with the workspace of FrontBoard that all scenes of apps are in.
     */
    Map<String, Object> createIdentity(String sceneId) {
        Map<String, Object> identity = createCodedObject("FBSSceneIdentity");
        identity.put("i", sceneId);
        identity.put("iw", "FBSceneManager");
        return identity;
    }

    Map<String, Object> createTransitionContext() {
        String className = "UIApplicationSceneTransitionContext";
        Map<String, Object> context = systemVersion < 17 ? createObject(className) : createCodedObject(className), activate = createObject("BSMutableSettings");
        activate.put("objects", Collections.singletonList(createSetting(systemVersion < 11 ? 6 : systemVersion < 17 ? 7 : 8, ACTIVATE)));
        context.put(systemVersion < 17 ? "otherSettings" : "_legacyOtherSettings", activate);
        return context;
    }

    private Map<String, Object> createClientSettings() {
        return createDiff("FBSSceneClientSettingsDiff", "UIApplicationSceneClientSettings", Collections.emptyList(), Collections.emptyList(), null);
    }

    private Map<String, Object> createSettings() {
        List<Object> settings = new ArrayList<>();
        int number = 2;
        if (systemVersion >= 11) {
            settings.add(createDisplaySetting(getNumber(DISPLAY, number++)));
        }
        settings.add(createFrameSetting(getNumber(FRAME, number++)));
        settings.add(createSetting(getNumber(LEVEL, number++), 1d));
        settings.add(createSetting(getNumber(ORIENTATION, number), PORTRAIT));
        Map<String, Object> other = createObject("BSMutableSettings");
        other.put("flags", Arrays.asList(createFlag(6), createFlag(7))); // it is told how the device is held, and may show alerts
        if (systemVersion >= 11) {
            other.put("objects", Collections.singletonList(createSetting(systemVersion == 12 ? 15 : 13, PORTRAIT))); // how the device is held
        }
        List<Object> flags = systemVersion < 13 ? Collections.emptyList() : Collections.singletonList(createFlag(getNumber(FOREGROUND, 6)));
        if (systemVersion >= 17) {
            return createKeyedDiff(settings, flags, other);
        }
        return createDiff("FBSSceneSettingsDiff", "UIApplicationSceneSettings", settings, flags, other);
    }

    /**
     * What an app is told since iOS 17: the settings of any scene with their names, and those that only an app has with numbers.
     */
    private Map<String, Object> createKeyedDiff(List<Object> settings, List<Object> flags, Map<String, Object> other) {
        Map<String, Object> changes = createObject("BSMutableKeyedSettings");
        changes.put("objects", settings);
        changes.put("flags", flags);
        changes.put("BSKeys", Arrays.asList(DISPLAY, FRAME, LEVEL, ORIENTATION, FOREGROUND));
        Map<String, Object> mainDiff = createCodedObject("BSKeyedSettingsDiff"), otherDiff = createCodedObject("BSSettingsDiff");
        mainDiff.put("_changes", changes);
        otherDiff.put("_changes", other);
        Map<String, Object> diff = createObject("FBSSceneSettingsDiff");
        diff.put("settingsClass", "UIApplicationSceneSettings");
        diff.put("mainDiff", mainDiff);
        diff.put("otherDiff", otherDiff);
        return diff;
    }

    /**
     * @param number until iOS 16
     * @return since iOS 17 the hash that CoreFoundation has for the name
     */
    private long getNumber(String name, int number) {
        if (systemVersion < 17) {
            return number;
        }
        long hash = name.length();
        int i = 0;
        for (; i + 4 <= name.length(); i += 4) {
            hash = hash * 67503105 + name.charAt(i) * 16974593 + name.charAt(i + 1) * 66049 + name.charAt(i + 2) * 257 + name.charAt(i + 3);
        }
        for (; i < name.length(); i++) {
            hash = hash * 257 + name.charAt(i);
        }
        return hash + (hash << (name.length() & 31));
    }

    private static Object unsigned(long value) {
        return new XpcDictionary.Unsigned(value);
    }

    private static List<Object> createFlag(long number) {
        return Arrays.asList(unsigned(number), true);
    }

    private List<Object> createSetting(long number, Object value) {
        if (systemVersion < 18) {
            return Arrays.asList(unsigned(number), value, systemVersion < 15 ? (Object) true : PLAIN);
        }
        byte[] list = BinaryPlist16.write(BinaryPlist16.Format.BPLIST_17, Collections.singletonMap(SECURE_VALUE, value));
        return Arrays.asList(unsigned(number), Collections.singletonMap("root", list), PROPERTY_LIST);
    }

    private static List<Object> createSettingWithClass(long number, String className, Map<String, Object> value) {
        Map<String, Object> setting = new LinkedHashMap<>();
        setting.put(SECURE_CLASS, className);
        setting.put(SECURE_VALUE, value);
        return Arrays.asList(unsigned(number), setting, WITH_CLASS);
    }

    private List<Object> createFrameSetting(long number) {
        int width = Screen.WIDTH / Screen.SCALE, height = Screen.HEIGHT / Screen.SCALE;
        if (systemVersion < 18) {
            return Arrays.asList(unsigned(number), KeyedArchive.ofRect(width, height), systemVersion < 15 ? (Object) false : ARCHIVED);
        }
        Map<String, Object> value = createCodedObject("NSValue");
        value.put("type", "{CGRect={CGPoint=dd}{CGSize=dd}}");
        value.put("data", MachMessage.allocate(32).putDouble(0).putDouble(0).putDouble(width).putDouble(height).array());
        return createSettingWithClass(number, "NSValue", value);
    }

    private Map<String, Object> createDisplay() {
        Map<String, Object> display = createObject("FBSDisplay");
        display.put("displayID", unsigned(1));
        display.put("seed", unsigned(1));
        display.put("scale", (double) Screen.SCALE);
        display.put("tags", 0L);
        if (systemVersion < 9) {
            display.put("main", true);
            return display;
        }
        display.put("type", unsigned(0));
        display.put("external", false);
        display.put("refBounds", Arrays.asList(0d, 0d, (double) (Screen.WIDTH / Screen.SCALE), (double) (Screen.HEIGHT / Screen.SCALE)));
        display.put("orientation", 0d);
        display.put("pid", 0L);
        return display;
    }

    private List<Object> createDisplaySetting(long number) {
        Map<String, Object> configuration = createDisplayConfiguration();
        if (systemVersion < 13) {
            return Arrays.asList(unsigned(number), configuration);
        }
        if (systemVersion >= 18) {
            return createSettingWithClass(number, "FBSDisplayConfiguration", configuration);
        }
        if (systemVersion >= 15) {
            return Arrays.asList(unsigned(number), configuration, ENCODED);
        }
        Map<String, Object> setting = new LinkedHashMap<>();
        setting.put("__xpcObjectIdentifier", unsigned(1)); // an object with a class
        setting.put("__xpcObjectValue", configuration);
        return Arrays.asList(unsigned(number), setting);
    }

    Map<String, Object> createDisplayConfiguration() {
        Map<String, Object> mode = createObject("FBSDisplayMode");
        mode.put("width", unsigned(Screen.WIDTH));
        mode.put("height", unsigned(Screen.HEIGHT));
        mode.put("preferredScale", unsigned(Screen.SCALE));
        mode.put("refreshRate", 60d);
        Map<String, Object> identity = createObject("FBSDisplayIdentity");
        identity.put("type", 0L); // the main one
        identity.put("connectionType", 0L); // it is built in: since iOS 16 a configuration is not valid without these two
        identity.put("displayID", unsigned(1));
        Map<String, Object> configuration = createObject("FBSDisplayConfiguration");
        if (systemVersion < 12) {
            configuration.put("overscanCompensation", 1L);
        } else {
            mode.put("virtual", false);
            configuration.put("renderingCenter", Arrays.asList(Screen.WIDTH / 2d, Screen.HEIGHT / 2d));
        }
        configuration.put("deviceName", "primary");
        configuration.put("name", "LCD");
        configuration.put("seed", unsigned(1));
        configuration.put("currentMode", mode);
        configuration.put("identity", identity);
        return configuration;
    }

    /**
     * @param other the settings that only an app has, null for none
     */
    private Map<String, Object> createDiff(String className, String settingsClass, List<Object> settings, List<Object> flags, Map<String, Object> other) {
        List<Object> all = new ArrayList<>(settings);
        all.add(createSetting(CLASS, settingsClass));
        Map<String, Object> diff = createObject(className);
        if (systemVersion < 9) {
            diff.put("objects", all);
            return diff;
        }
        Map<String, Object> changes = createObject("BSMutableSettings");
        changes.put("objects", all);
        if (!flags.isEmpty()) {
            changes.put("flags", flags);
        }
        diff.put("settingsClass", settingsClass);
        diff.put("changes", changes);
        if (other != null) {
            Map<String, Object> otherDiff = createObject("BSSettingsDiff");
            otherDiff.put("changes", other);
            diff.put("otherDiff", otherDiff);
        }
        return diff;
    }

}
