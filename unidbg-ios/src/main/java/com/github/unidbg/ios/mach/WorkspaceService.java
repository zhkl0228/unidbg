package com.github.unidbg.ios.mach;

import com.dd.plist.BinaryPropertyListWriter;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.UID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What SpringBoard tells an app: that it has been launched, and what it shows on the screen.
 */
public final class WorkspaceService extends XpcService {

    private static final Logger log = LoggerFactory.getLogger(WorkspaceService.class);

    public static final String SERVICE_NAME = "com.apple.frontboard.workspace";

    private static final String TYPE = "message", EVENT = "event";
    private static final String CLASS = "bs_encodedObjectClassName";

    /*
     * What the app sends.
     */
    private static final int CONNECT = 0;
    private static final int ATTACH_LAYER = 11, UPDATE_LAYER = 12, DETACH_LAYER = 13; // that it has of the render server
    private static final int CLIENT_SETTINGS = 14; // how its scene wants to be shown

    private static final long LAUNCH = 1;
    private static final long END_TRANSACTION = 3;
    private static final long CREATE_SCENE = 5;

    private static final long PORTRAIT = 1;
    private static final long ACTIVATE = 1; // what the app does with its scene

    private final String app;
    private final int systemVersion;
    private final Runnable launched;

    /**
     * @param app      the identifier of its bundle
     * @param launched runs when the app is active
     */
    public WorkspaceService(String app, int systemVersion, Runnable launched) {
        this.app = app;
        this.systemVersion = systemVersion;
        this.launched = launched;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        switch (((Long) request.get(TYPE)).intValue()) {
            case CONNECT:
                break;
            case ATTACH_LAYER:
            case UPDATE_LAYER:
            case DETACH_LAYER:
            case CLIENT_SETTINGS:
                log.debug("request={}", request);
                return null;
            default:
                log.warn("SpringBoard has no answer to {}", request);
                return null;
        }
        Map<String, Object> process = createObject("FBSProcessHandle");
        process.put("pid", 58L);
        process.put("bundleID", "com.apple.springboard");
        process.put("name", "SpringBoard");
        process.put("bundlePath", "/System/Library/CoreServices/SpringBoard.app");
        Map<String, Object> event = createObject("FBSWorkspaceConnectEvent");
        event.put("processHandle", process);
        return Collections.singletonMap(EVENT, event);
    }

    @Override
    protected List<Map<String, Object>> createEvents(Map<String, Object> request) {
        return (Long) request.get(TYPE) != CONNECT ? Collections.emptyList() : Arrays.asList(
                createMessage(LAUNCH, createObject("FBSUIApplicationLaunchEvent")),
                createMessage(CREATE_SCENE, createScene()),
                Collections.singletonMap(TYPE, END_TRANSACTION));
    }

    @Override
    protected boolean isAnswered(Map<String, Object> event) {
        return event.containsKey(EVENT);
    }

    @Override
    protected void handleAnswer(Map<String, Object> event, Map<String, Object> answer) {
        log.debug("event={}, answer={}", event, answer);
        if ((Long) event.get(TYPE) == CREATE_SCENE) {
            launched.run();
        }
    }

    private static Map<String, Object> createMessage(long type, Map<String, Object> event) {
        Map<String, Object> message = new LinkedHashMap<>();
        message.put(TYPE, type);
        message.put(EVENT, event);
        return message;
    }

    private static Map<String, Object> createObject(String className) {
        Map<String, Object> object = new LinkedHashMap<>();
        object.put(CLASS, className);
        return object;
    }

    /**
     * What an app shows: one scene as large as the screen.
     */
    private Map<String, Object> createScene() {
        Map<String, Object> scene = createObject("FBSWorkspaceCreateSceneEvent");
        scene.put("sceneID", app);
        if (systemVersion < 11) {
            scene.put("display", createDisplay());
        }
        scene.put("settings", createSettings());
        scene.put("clientSettings", createDiff("FBSSceneClientSettingsDiff", "UIApplicationSceneClientSettings", Collections.emptyList(), null));
        Map<String, Object> context = createObject("UIApplicationSceneTransitionContext"), activate = createObject("BSMutableSettings");
        activate.put("objects", Collections.singletonList(createSetting(systemVersion < 11 ? 6 : 7, ACTIVATE)));
        context.put("otherSettings", activate);
        scene.put("transitionContext", context);
        if (systemVersion >= 10) {
            scene.put("specClass", "UIApplicationSceneSpecification");
        }
        return scene;
    }

    private Map<String, Object> createSettings() {
        List<Object> settings = new ArrayList<>();
        int number = 2;
        if (systemVersion >= 11) {
            settings.add(Arrays.asList(unsigned(number++), createDisplayConfiguration()));
        }
        settings.add(Arrays.asList(unsigned(number++), archive("{{0, 0}, {" + Screen.WIDTH / Screen.SCALE + ", " + Screen.HEIGHT / Screen.SCALE + "}}"), false));
        settings.add(createSetting(number++, 1d)); // the level
        settings.add(createSetting(number, PORTRAIT));
        Map<String, Object> other = createObject("BSMutableSettings");
        other.put("flags", Arrays.asList(Arrays.asList(unsigned(6), true), Arrays.asList(unsigned(7), true))); // it is told how the device is held, and may show alerts
        if (systemVersion >= 11) {
            other.put("objects", Collections.singletonList(createSetting(systemVersion < 12 ? 13 : 15, PORTRAIT))); // how the device is held
        }
        return createDiff("FBSSceneSettingsDiff", "UIApplicationSceneSettings", settings, other);
    }

    private static Object unsigned(long value) {
        return new XpcDictionary.Unsigned(value);
    }

    private static List<Object> createSetting(int number, Object value) {
        return Arrays.asList(unsigned(number), value, true);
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

    private Map<String, Object> createDisplayConfiguration() {
        Map<String, Object> mode = createObject("FBSDisplayMode");
        mode.put("width", unsigned(Screen.WIDTH));
        mode.put("height", unsigned(Screen.HEIGHT));
        mode.put("preferredScale", unsigned(Screen.SCALE));
        mode.put("refreshRate", 60d);
        Map<String, Object> identity = createObject("FBSDisplayIdentity");
        identity.put("type", 0L);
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
    private Map<String, Object> createDiff(String className, String settingsClass, List<Object> settings, Map<String, Object> other) {
        List<Object> all = new ArrayList<>(settings);
        all.add(createSetting(1, settingsClass));
        Map<String, Object> diff = createObject(className);
        if (systemVersion < 9) {
            diff.put("objects", all);
            return diff;
        }
        Map<String, Object> changes = createObject("BSMutableSettings");
        changes.put("objects", all);
        diff.put("settingsClass", settingsClass);
        diff.put("changes", changes);
        if (other != null) {
            Map<String, Object> otherDiff = createObject("BSSettingsDiff");
            otherDiff.put("changes", other);
            diff.put("otherDiff", otherDiff);
        }
        return diff;
    }

    private static byte[] archive(String rect) {
        NSDictionary value = new NSDictionary(), type = new NSDictionary(), top = new NSDictionary(), archive = new NSDictionary();
        value.put("NS.rectval", new UID("", new byte[]{2}));
        value.put("NS.special", 3);
        value.put("$class", new UID("", new byte[]{3}));
        type.put("$classname", "NSValue");
        type.put("$classes", NSObject.fromJavaObject(new String[]{"NSValue", "NSObject"}));
        top.put("root", new UID("", new byte[]{1}));
        archive.put("$version", 100000);
        archive.put("$archiver", "NSKeyedArchiver");
        archive.put("$top", top);
        archive.put("$objects", NSObject.fromJavaObject(new Object[]{"$null", value, rect, type}));
        try {
            return BinaryPropertyListWriter.writeToArray(archive);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

}
