package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;

/**
 * What an app of iOS 7 and SpringBoard tell each other: with events of GraphicsServices, of which one launches the app. Later
 * there is a {@link WorkspaceService}.
 */
public final class EventService implements MachService, Mach {

    private static final Logger log = LoggerFactory.getLogger(EventService.class);

    private static final int MESSAGE_ID = 123;

    private static final int LAUNCH = 2000; // kGSEventApplicationLaunch
    private static final int ACTIVE = 2001; // from the app, when it has been launched

    /*
     * Offsets in the message without its header, which begins with the type.
     */
    private static final int INFO_SIZE = 48;
    private static final int INFO = 60;

    /*
     * What a launch tells.
     */
    private static final int ORIENTATION = 12;
    private static final int LAUNCH_SIZE = 40;

    private static final int PORTRAIT = 1;

    private final Runnable launched;

    /**
     * @param launched runs when the app is active
     */
    public EventService(Runnable launched) {
        this.launched = launched;
    }

    /**
     * @return the port where the app receives its events, which is known to launchd by the identifier of the bundle: the app is
     * launched by the first one
     */
    public static PortRight createPort() {
        ByteBuffer launch = MachMessage.allocate(INFO + LAUNCH_SIZE);
        launch.putInt(LAUNCH);
        launch.putInt(INFO_SIZE, LAUNCH_SIZE);
        launch.putInt(INFO + ORIENTATION, PORTRAIT);
        MachPort port = new MachPort();
        port.send(new MachMessage(MESSAGE_ID, port.makeSend(), launch.array()));
        return new PortRight(port, MACH_MSG_TYPE_MOVE_RECEIVE);
    }

    @Override
    public MachMessage handle(MachMessage request) {
        int type = request.getContent().getInt();
        log.debug("type={}, request={}", type, request);
        if (type == ACTIVE) {
            launched.run();
        }
        return null;
    }

}
