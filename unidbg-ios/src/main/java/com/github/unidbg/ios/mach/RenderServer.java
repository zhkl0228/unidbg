package com.github.unidbg.ios.mach;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.github.unidbg.utils.Inspector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * backboardd in its role for QuartzCore of a firmware. It knows the screen, but does not draw.
 */
public final class RenderServer implements MachService {

    private static final Logger log = LoggerFactory.getLogger(RenderServer.class);

    public static final String SERVICE_NAME = "com.apple.CARenderServer";

    private static final int GET_DISPLAYS = 40231;
    private static final int GET_DISPLAY = 40232;

    private static final int DISPLAY_ID = 1;

    private static final long PANEL_MODE = -1; // of a display that has one mode only

    @Override
    public MachMessage handle(MachMessage request) {
        switch (request.id) {
            case GET_DISPLAYS: {
                byte[] displays = new NSArray(describeDisplay()).toXMLPropertyList().getBytes(StandardCharsets.UTF_8);
                return request.createReply(new byte[][]{displays}, displays.length);
            }
            case GET_DISPLAY:
                return describe(request);
            default:
                log.warn("{}", Inspector.inspectString(request.body, "The render server fails for an unknown request: " + request));
                return request.createReply(Mach.MIG_BAD_ID);
        }
    }

    private static NSDictionary describeDisplay() {
        NSDictionary display = new NSDictionary();
        display.put("kCADisplayName", "LCD");
        display.put("kCADisplayDeviceName", "primary");
        display.put("kCADisplayId", DISPLAY_ID);
        return display;
    }

    /**
     * What a CADisplay is made of.
     */
    private static MachMessage describe(MachMessage request) {
        if (request.getArgument(0) != DISPLAY_ID) {
            throw new UnsupportedOperationException("display=" + request.getArgument(0));
        }
        byte[] modes = MachMessage.allocate(8).putLong(PANEL_MODE).array();
        int modesOffset = MachMessage.COUNT_SIZE, stateOffset = modesOffset + MessageDescriptor.Memory.SIZE, offset = stateOffset + MessageDescriptor.Right.SIZE;
        ByteBuffer body = MachMessage.allocate(offset + 196);
        body.putInt(2).position(offset);
        MachMessage.putNdr(body);
        body.putInt(1).putInt(0); // how often it has changed, and the connection
        for (int i = 0; i < 3; i++) {
            body.putInt(0).putInt(1).putInt(0); // an empty text: the identifier, the container and the product of a display that one can connect
        }
        body.putInt(modes.length).putLong(PANEL_MODE).putLong(PANEL_MODE); // the current mode and the preferred one
        for (int i = 0; i < 2; i++) {
            body.putInt(0).putInt(0).putInt(Screen.WIDTH).putInt(Screen.HEIGHT); // the bounds and the frame
        }
        body.putInt(0); // external, overscanned, can be cloned, is cloned, has extended colors
        body.putInt(0).putInt(0); // a tag and the process it is for
        body.putFloat(1).putFloat(1).putInt(1); // how much of it is seen, without an adjustment
        body.putDouble(Screen.FRAME_DURATION).putDouble(Screen.FRAME_DURATION).putInt(1); // which no frame is shorter than
        body.putInt(0).putInt(0); // the native orientation and the current one
        body.putLong(0); // the size of the memory with the state
        body.putInt(0); // the version of a table
        body.putInt(0).putInt(0).putInt(0).putInt(0).putInt(0); // the attributes of a display that one can connect
        body.putInt(0).putInt(0); // the preferences for HDR
        return request.createReply(true, body.array(), Arrays.asList(
                new MessageDescriptor.Memory(modesOffset, modes, Mach.MACH_MSG_VIRTUAL_COPY),
                new MessageDescriptor.Right(stateOffset, PortRight.createInvalid(Mach.MACH_MSG_TYPE_MOVE_SEND, Mach.MACH_PORT_NULL))));
    }

}
