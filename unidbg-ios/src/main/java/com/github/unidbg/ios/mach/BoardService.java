package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SpringBoard as an app sees it since iOS 13. BoardServices has one connection to it, on which the client opens a channel
 * for each of its services. A message names the method to call, and has the arguments under their number.
 */
public final class BoardService extends XpcService {

    private static final Logger log = LoggerFactory.getLogger(BoardService.class);

    public static final String SERVICE_NAME = "com.apple.frontboard.systemappservices";

    private static final String MESSAGE = "bsxpc", CONNECT = "connect", INVALIDATE = "invalidate";
    private static final String CONTEXT = "bsxpc_context";
    private static final String CHANNEL = "bsxpc_CID", OPENED_BY_RECEIVER = "bsxpc_CIDr";
    private static final String METHOD = "bsxpc_SEL";
    private static final String FIRST = "1", SECOND = "2", THIRD = "3", FOURTH = "4";

    private static final String WORKSPACE = "com.apple.frontboard.workspace-service";

    private static final String HANDSHAKE = "handshakeWithRemnants:"; // tells the scenes that the app still has

    /** A service for messages with a number instead of a method, each channel of which is for one facility. */
    private static final String FACILITY = "fbs_facilityID", FACILITY_MESSAGE = "message", FACILITY_VALUES = "fbs_message", ACCEPTED = "fbs_accept";
    private static final long FACILITY_CONNECT = 0x636f6e6e656374L; // "connect"

    private static final String ORIENTATION_OBSERVER = "com.apple.frontboardservices.orientation-observer";
    private static final long GET_ORIENTATION = 1;

    private static final long LIGHT = 1;

    private final String app;
    private final int systemVersion;
    private final Scene scene;
    private final Runnable launched;
    private final Map<Object, String> channels = new HashMap<>();

    /**
     * @param app      the identifier of its bundle
     * @param launched runs when the app is active
     */
    public BoardService(String app, int systemVersion, Runnable launched) {
        this.app = app;
        this.systemVersion = systemVersion;
        this.scene = new Scene(systemVersion);
        this.launched = launched;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        log.debug("request={}", request);
        if (CONNECT.equals(request.get(MESSAGE))) {
            if (request.containsKey(CHANNEL)) {
                channels.put(request.get(CHANNEL), getService(request));
            }
            return Collections.emptyMap();
        }
        if (INVALIDATE.equals(request.get(MESSAGE))) {
            channels.remove(request.get(CHANNEL));
            return null;
        }
        if (request.containsKey(FACILITY_MESSAGE)) {
            return answerFacility(request);
        }
        String method = (String) request.get(METHOD);
        switch (method) {
            case "initializeClientWithCompletion:": // up to iOS 13
            case "initializeClientWithParameters:completion:":
                return Collections.singletonMap(FIRST, createInitializationContext());
            case "sceneID:didUpdateClientSettingsWithDiff:transitionContext:": // how the app wants its scene to be shown
            case HANDSHAKE:
                return null;
            case "sceneID:didUpdateClientSettingsWithDiff:transitionContext:completion:": // since iOS 17 it is told of an error, there is none
                return Collections.emptyMap();
            default:
                log.warn("SpringBoard has no answer to {}: {}", channels.get(request.get(CHANNEL)), request);
                return null;
        }
    }

    private Map<String, Object> answerFacility(Map<String, Object> request) {
        String facility = channels.get(request.get(CHANNEL));
        long message = (Long) request.get(FACILITY_MESSAGE);
        boolean known = ORIENTATION_OBSERVER.equals(facility);
        if (known && message == GET_ORIENTATION) {
            Map<String, Object> orientation = new LinkedHashMap<>();
            orientation.put("uiorientation", Scene.PORTRAIT);
            orientation.put("sequence-number", new XpcDictionary.Unsigned(1)); // it never changes
            return Collections.singletonMap(FACILITY_VALUES, orientation);
        }
        if (!known || message != FACILITY_CONNECT) {
            log.warn("SpringBoard has no answer to the facility {}: {}", facility, request);
        }
        return message == FACILITY_CONNECT ? Collections.singletonMap(ACCEPTED, known) : null;
    }

    /**
     * @return the facility for a channel to one
     */
    private static String getService(Map<String, Object> connect) {
        Map<?, ?> message = (Map<?, ?>) ((Map<?, ?>) connect.get(CONTEXT)).get("message");
        Object facility = ((Map<?, ?>) message.get("clientContext")).get(FACILITY);
        return (String) (facility == null ? message.get("s") : facility);
    }

    @Override
    protected List<Map<String, Object>> createEvents(Map<String, Object> request) {
        boolean ready = systemVersion < 14 ? CONNECT.equals(request.get(MESSAGE)) : HANDSHAKE.equals(request.get(METHOD));
        if (!ready || !WORKSPACE.equals(channels.get(request.get(CHANNEL)))) {
            return Collections.emptyList();
        }
        Map<String, Object> event = new LinkedHashMap<>();
        event.put(CHANNEL, new XpcDictionary.Unsigned((Long) request.get(CHANNEL)));
        event.put(OPENED_BY_RECEIVER, true);
        String sceneId = "sceneID:" + app + "-default";
        if (systemVersion < 14) {
            event.put(METHOD, "sceneID:createWithParameters:transitionContext:completion:");
            event.put(FIRST, sceneId);
            event.put(SECOND, scene.createParameters());
            event.put(THIRD, scene.createTransitionContext());
        } else if (systemVersion < 16) {
            event.put(METHOD, "createWithSceneID:groupID:parameters:transitionContext:completion:");
            event.put(FIRST, sceneId);
            event.put(SECOND, app);
            event.put(THIRD, scene.createParameters());
            event.put(FOURTH, scene.createTransitionContext());
        } else {
            event.put(METHOD, "createSceneWithIdentity:parameters:transitionContext:completion:");
            event.put(FIRST, scene.createIdentity(sceneId));
            event.put(SECOND, scene.createParameters());
            event.put(THIRD, scene.createTransitionContext());
        }
        return Collections.singletonList(event);
    }

    @Override
    protected boolean isAnswered(Map<String, Object> event) {
        return true;
    }

    @Override
    protected void handleAnswer(Map<String, Object> event, Map<String, Object> answer) {
        log.debug("event={}, answer={}", event, answer);
        launched.run();
    }

    private Map<String, Object> createInitializationContext() {
        Map<String, Object> edges = scene.createObject("UISApplicationSupportDisplayEdgeInfo"); // none, the screen is a rectangle
        Map<String, Object> display = scene.createObject("UISMutableDisplayContext");
        display.put("DisplayConfiguration", scene.createDisplayConfiguration());
        display.put("DisplayEdgeInfo", edges);
        display.put("UserInterfaceStyle", new XpcDictionary.Unsigned(LIGHT));
        Map<String, Object> device = scene.createCodedObject("UISDeviceContext"), values = new LinkedHashMap<>();
        values.put("UISDeviceContextDeviceClassKey", 1L); // an iPhone
        values.put("UISDeviceContextHomeButtonTypeKey", 1L); // that has a button
        values.put("UISDeviceContextDeviceCornerRadiusKey", 0d);
        device.put("DeviceContextInfo", systemVersion < 14 ? KeyedArchive.ofDictionary(values) : values);
        Map<String, Object> context = scene.createCodedObject("UISApplicationInitializationContext");
        context.put(systemVersion < 16 ? "_UISDisplayContextKey" : "_UISMainDisplayContextKey", display);
        context.put("_UISDeviceContextKey", device);
        return context;
    }

}
