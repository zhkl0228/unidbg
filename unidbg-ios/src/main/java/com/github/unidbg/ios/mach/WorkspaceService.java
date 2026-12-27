package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What SpringBoard tells an app until iOS 12: that it has been launched, and what it shows on the screen.
 */
public final class WorkspaceService extends XpcService {

    private static final Logger log = LoggerFactory.getLogger(WorkspaceService.class);

    public static final String SERVICE_NAME = "com.apple.frontboard.workspace";

    private static final String TYPE = "message", EVENT = "event";

    /*
     * What the app sends.
     */
    private static final int CONNECT = 0;
    private static final int ATTACH_LAYER = 11, UPDATE_LAYER = 12, DETACH_LAYER = 13; // that it has of the render server
    private static final int CLIENT_SETTINGS = 14; // how its scene wants to be shown

    private static final long LAUNCH = 1;
    private static final long END_TRANSACTION = 3;
    private static final long CREATE_SCENE = 5;

    private final String app;
    private final Scene scene;
    private final Runnable launched;

    /**
     * @param app      the identifier of its bundle
     * @param launched runs when the app is active
     */
    public WorkspaceService(String app, int systemVersion, Runnable launched) {
        this.app = app;
        this.scene = new Scene(systemVersion);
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
        Map<String, Object> process = scene.createObject("FBSProcessHandle");
        process.put("pid", 58L);
        process.put("bundleID", "com.apple.springboard");
        process.put("name", "SpringBoard");
        process.put("bundlePath", "/System/Library/CoreServices/SpringBoard.app");
        Map<String, Object> event = scene.createObject("FBSWorkspaceConnectEvent");
        event.put("processHandle", process);
        return Collections.singletonMap(EVENT, event);
    }

    @Override
    protected List<Map<String, Object>> createEvents(Map<String, Object> request) {
        return (Long) request.get(TYPE) != CONNECT ? Collections.emptyList() : Arrays.asList(
                createMessage(LAUNCH, scene.createObject("FBSUIApplicationLaunchEvent")),
                createMessage(CREATE_SCENE, scene.createEvent(app)),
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

}
