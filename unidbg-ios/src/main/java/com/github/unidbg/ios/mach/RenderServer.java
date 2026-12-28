package com.github.unidbg.ios.mach;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.github.unidbg.utils.Inspector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.Supplier;

/**
 * backboardd in its role for QuartzCore of a firmware. It knows the screen, but does not draw.
 */
public final class RenderServer implements MachService {

    private static final Logger log = LoggerFactory.getLogger(RenderServer.class);

    public static final String SERVICE_NAME = "com.apple.CARenderServer";

    private static final int PID = 28;

    private static final int PING = 40200;
    private static final int REGISTER_CLIENT = 40202, REGISTER_CLIENT_WITH_OPTIONS = 40203;
    private static final int DELETE_CLIENT = 40204;
    private static final int SET_FENCE = 40207; // up to iOS 9, by a number instead of a port
    private static final int SET_FENCE_AND_WAIT = 40211; // since iOS 12, and since iOS 14 the one that takes a context from its fences
    private static final int APPLY_FENCES = 40210; // since iOS 14

    private static final int FIRST_VERSION = 7;
    private static final int NONE = 0; // for what no client of the version asks for
    /**
     * The numbers of those requests that have another one in nearly every version: for the displays, to create the port of a fence,
     * for the alignment that is needed, and for the largest surface. Up to iOS 13 the message that sets such a fence is the one after
     * that which creates it.
     */
    private static final int[][] NUMBERS = {
            {40218, 40208, NONE, NONE},
            {40223, 40208, NONE, NONE},
            {40226, 40208, 40233, NONE},
            {40225, 40207, 40232, NONE},
            {40225, 40208, 40234, NONE},
            {40231, 40209, 40241, NONE},
            {40232, 40209, 40245, NONE},
            {40231, 40209, 40244, 40263},
            {40231, 40209, 40249, 40269},
            {40231, 40209, 40252, 40274},
            {40231, 40209, 40255, 40276},
            {40231, 40209, 40257, 40278},
            {40231, 40209, 40257, 40276}, // of iOS 26, which came after iOS 18
            {40232, 40209, 40258, 40277},
    };

    private static final int DISPLAY_OFFSET = 1; // from the request for the displays to the one for one display
    private static final int EDR_STATE_OFFSET = 2; // since iOS 18, to the one for how much brighter than white it can be
    private static final int NEEDED_ALIGNMENT = 4;

    private static final int DISPLAY_ID = 1;

    private static final long PANEL_MODE = -1; // of a display that has one mode only
    private static final int PANEL_MODE_9 = 1; // up to iOS 9, where a mode is a number

    private final int systemVersion;
    private final int getDisplays, createFencePort, getNeededAlignment, getMaxSurfaceSize;
    private final Supplier<String> identifierSupplier;
    private int lastContext;
    private int lastFence;

    /**
     * @param systemVersion the major version of the libraries
     * @param identifierSupplier that of the QuartzCore which the server runs with
     */
    public RenderServer(int systemVersion, Supplier<String> identifierSupplier) {
        this.systemVersion = systemVersion;
        this.identifierSupplier = identifierSupplier;
        int[] numbers = NUMBERS[systemVersion - (systemVersion < 26 ? FIRST_VERSION : FIRST_VERSION + 7)];
        getDisplays = numbers[0];
        createFencePort = numbers[1];
        getNeededAlignment = numbers[2];
        getMaxSurfaceSize = numbers[3];
    }

    @Override
    public MachMessage handle(MachMessage request) {
        // Since iOS 17 there is only one way to register, and the numbers from there to that for the displays are one less
        int id = systemVersion >= 17 && request.id > REGISTER_CLIENT && request.id < getDisplays ? request.id + 1 : request.id;
        if (id == PING || systemVersion >= 12 && id == SET_FENCE_AND_WAIT) {
            request.releaseDescriptors();
            return request.createReply(Mach.KERN_SUCCESS);
        }
        if (id == REGISTER_CLIENT || id == REGISTER_CLIENT_WITH_OPTIONS) {
            PortRight context = new MachPort("render context", new RenderContext(this, request)).makeSend();
            return systemVersion < 26 ? request.createReply(context, ++lastContext, PID) : describeRegistration(request, context);
        }
        if (id == createFencePort) { // to have what several clients draw appear at once
            PortRight fence = new MachPort("render fence", null).makeSend();
            return systemVersion < 14 ? request.createReply(fence) : request.createReply(fence, ++lastFence, 0); // a number of 64 bits
        }
        if (id == DELETE_CLIENT || systemVersion < 14 && id == createFencePort + 1 || systemVersion < 10 && id == SET_FENCE) {
            request.releaseDescriptors();
            return null; // which nobody waits for: nothing is drawn, with a fence or without
        }
        if (id == getNeededAlignment) {
            return request.createReply(Mach.KERN_SUCCESS, NEEDED_ALIGNMENT);
        }
        if (systemVersion >= 14 && id == APPLY_FENCES) {
            request.releaseDescriptors();
            return request.createReply(new byte[2][0], 0, 0); // none of the fences was there before, with the contexts that have it
        }
        if (id == getMaxSurfaceSize) {
            return request.createReply(Mach.KERN_FAILURE); // the app asks IOSurface itself then
        }
        switch (id - getDisplays) {
            case 0: {
                byte[] displays = new NSArray(describeDisplay()).toXMLPropertyList().getBytes(StandardCharsets.UTF_8);
                return request.createReply(new byte[][]{displays}, displays.length);
            }
            case DISPLAY_OFFSET:
                return describe(request);
            case EDR_STATE_OFFSET:
                if (systemVersion >= 18) {
                    return request.createReply(PortRight.createInvalid(Mach.MACH_MSG_TYPE_MOVE_SEND, Mach.MACH_PORT_NULL), 0, 0); // no memory with a state, so it is not
                }
            default:
                log.warn("{}", Inspector.inspectString(request.body, "The render server fails for an unknown request: " + request));
                return request.createReply(Mach.MIG_BAD_ID);
        }
    }

    /**
     * Since iOS 26 there is a second port, to show the context in another process.
     */
    private MachMessage describeRegistration(MachMessage request, PortRight context) {
        byte[] identifier = identifierSupplier.get().getBytes(StandardCharsets.UTF_8);
        int hostOffset = MachMessage.COUNT_SIZE + MessageDescriptor.Right.SIZE, offset = hostOffset + MessageDescriptor.Right.SIZE;
        ByteBuffer body = MachMessage.allocate(offset + 68);
        body.putInt(2).position(offset);
        MachMessage.putNdr(body).putInt(++lastContext).putInt(PID);
        body.putInt(0).putInt(identifier.length + 1).put(identifier); // which a client compares with its own one in an internal build
        // what follows is 0: the end of the text, and whether it is not to be compared
        return request.createReply(true, body.array(), Arrays.asList(new MessageDescriptor.Right(MachMessage.COUNT_SIZE, context),
                new MessageDescriptor.Right(hostOffset, new MachPort("render context host", null).makeSend())));
    }

    private static NSDictionary describeDisplay() {
        NSDictionary display = new NSDictionary();
        display.put("kCADisplayName", "LCD");
        display.put("kCADisplayDeviceName", "primary");
        display.put("kCADisplayId", DISPLAY_ID);
        return display;
    }

    private static int getDescriptionSize(int systemVersion) {
        switch (systemVersion) {
            case 10:
                return 132;
            case 11:
                return 152;
            case 12:
                return 196;
            case 13:
                return 208;
            case 14:
                return 232;
            default:
                return 248;
        }
    }

    /**
     * What a CADisplay is made of. Every version of the system has more to tell.
     */
    private MachMessage describe(MachMessage request) {
        if (request.getArgument(0) != DISPLAY_ID) {
            throw new UnsupportedOperationException("display=" + request.getArgument(0));
        }
        if (systemVersion < 10) {
            return describeInMessage(request);
        }
        byte[] modes = MachMessage.allocate(8).putLong(PANEL_MODE).array();
        if (systemVersion >= 16) {
            return describeSince16(request, modes);
        }
        int modesOffset = MachMessage.COUNT_SIZE, stateOffset = modesOffset + MessageDescriptor.Memory.SIZE, offset = stateOffset + MessageDescriptor.Right.SIZE;
        ByteBuffer body = MachMessage.allocate(offset + getDescriptionSize(systemVersion));
        body.putInt(2).position(offset);
        MachMessage.putNdr(body);
        body.putInt(1).putInt(0); // how often it has changed, and the connection
        for (int i = 0; i < (systemVersion < 12 ? 1 : 3); i++) {
            body.putInt(0).putInt(1).putInt(0); // an empty text: the identifier, the container and the product of a display that one can connect
        }
        body.putInt(modes.length).putLong(PANEL_MODE).putLong(PANEL_MODE); // the current mode and the preferred one
        if (systemVersion >= 13) {
            body.putDouble(0); // the latency
        }
        for (int i = 0; i < 2; i++) {
            body.putInt(0).putInt(0).putInt(Screen.WIDTH).putInt(Screen.HEIGHT); // the bounds and the frame
        }
        body.putInt(0); // external, overscanned, can be cloned, is cloned, has extended colors
        body.putInt(0).putInt(0); // a tag and the process it is for
        body.putFloat(1).putFloat(1).putInt(1); // how much of it is seen, without an adjustment
        for (int i = 0; i < (systemVersion < 15 ? 2 : 3); i++) {
            body.putDouble(Screen.FRAME_DURATION); // of a refresh, a heartbeat, and a refresh of the hardware
        }
        for (int i = 0; i < (systemVersion < 15 ? 1 : 2); i++) {
            body.putInt(1); // of how many of them a frame takes at least, and the preferred number
        }
        if (systemVersion >= 11) {
            body.putInt(0); // the native orientation
        }
        if (systemVersion >= 12) {
            body.putInt(0); // the current one
        }
        body.putLong(0); // the size of the memory with the state
        // what follows is 0: since iOS 11 the version of a table, and in iOS 12 the attributes of a display that one can connect, and the preferences for HDR
        return request.createReply(true, body.array(), Arrays.asList(
                new MessageDescriptor.Memory(modesOffset, modes, Mach.MACH_MSG_VIRTUAL_COPY),
                new MessageDescriptor.Right(stateOffset, PortRight.createInvalid(Mach.MACH_MSG_TYPE_MOVE_SEND, Mach.MACH_PORT_NULL))));
    }

    /**
     * What CADisplay of QuartzCore has as properties, in the order of its server, which is in QuartzCore too.
     */
    private MachMessage describeSince16(MachMessage request, byte[] modes) {
        List<MessageDescriptor> descriptors = new ArrayList<>();
        int memories = systemVersion < 18 ? 3 : 4; // besides the modes those for HDR, which are supported and which are preferred, and more about each mode
        for (int i = 0; i < memories; i++) {
            descriptors.add(new MessageDescriptor.Memory(MachMessage.COUNT_SIZE + i * MessageDescriptor.Memory.SIZE, i == 0 ? modes : new byte[0], Mach.MACH_MSG_VIRTUAL_COPY));
        }
        int stateOffset = MachMessage.COUNT_SIZE + descriptors.size() * MessageDescriptor.Memory.SIZE, offset = stateOffset + MessageDescriptor.Right.SIZE;
        descriptors.add(new MessageDescriptor.Right(stateOffset, PortRight.createInvalid(Mach.MACH_MSG_TYPE_MOVE_SEND, Mach.MACH_PORT_NULL)));
        if (systemVersion >= 27) {
            descriptors.add(new MessageDescriptor.Memory(offset, new byte[0], Mach.MACH_MSG_VIRTUAL_COPY)); // a property list with the identifiers the system has for it
            offset += MessageDescriptor.Memory.SIZE;
        }
        ByteBuffer body = MachMessage.allocate(offset + (systemVersion < 18 ? 360 : systemVersion < 26 ? 376 : systemVersion < 27 ? 384 : 412));
        body.putInt(descriptors.size()).position(offset);
        MachMessage.putNdr(body);
        body.putInt(1).putInt(0); // how often it has changed, and the connection
        for (int i = 0; i < 3; i++) {
            body.putInt(0).putInt(1).putInt(0); // an empty text: the identifier, the container and the product of a display that one can connect
        }
        body.putInt(modes.length).putInt(0).putInt(0).putInt(1).putInt(0); // the sizes of the memory, then the number of modes
        body.putLong(PANEL_MODE).putLong(PANEL_MODE); // the current mode and the preferred one
        body.putInt(TRANSPORT_MIPI).putDouble(0); // how it is connected, and the latency
        for (int i = 0; i < 2; i++) {
            body.putInt(0).putInt(0).putInt(Screen.WIDTH).putInt(Screen.HEIGHT); // the bounds and the frame
        }
        body.putInt(0); // external, overscanned, can be cloned, is cloned, has extended colors
        body.putInt(0).putInt(0); // a tag and the process it is for
        body.putFloat(1).putFloat(1).putInt(1); // how much of it is seen, without an adjustment
        body.putFloat(1).putFloat(1).putFloat(1).putFloat(1); // the logical scale, and the least one
        body.putInt(Screen.SCALE);
        body.putFloat(Screen.toMillimeters(Screen.WIDTH)).putFloat(Screen.toMillimeters(Screen.HEIGHT)).putInt(Screen.WIDTH).putInt(Screen.HEIGHT);
        if (systemVersion >= 18) {
            body.putInt(0).putInt(0).putInt(0); // the size of what there is about each mode, for how many, and a number for all of them
        }
        if (systemVersion >= 26) {
            body.putInt(0); // another one
        }
        if (systemVersion >= 27) {
            body.putLong(0).putInt(0).putLong(0).putInt(0); // and more of them
        }
        for (int i = 0; i < 3; i++) {
            body.putDouble(Screen.FRAME_DURATION); // of a refresh, a heartbeat, and a refresh of the hardware
        }
        body.putInt(1).putInt(1); // of how many of them a frame takes at least, and the preferred number
        // what follows is 0: whether the rate varies, the native orientation and the current one, the memory with the state, the attributes of a
        // display that one can connect, the preferences for HDR, what the current preset is and allows, and the size of the memory since iOS 27
        return request.createReply(true, body.array(), descriptors);
    }

    private static final int TRANSPORT_MIPI = 4;

    /**
     * Up to iOS 9 it takes no memory besides the message.
     */
    private MachMessage describeInMessage(MachMessage request) {
        ByteBuffer body = MachMessage.allocate(systemVersion < 8 ? 96 : systemVersion < 9 ? 112 : 120);
        MachMessage.putNdr(body).putInt(Mach.KERN_SUCCESS);
        body.putInt(1).putInt(0); // how often it has changed, and the connection
        body.putInt(0).putInt(1).putInt(0); // an empty identifier
        body.putInt(1 << PANEL_MODE_9).putInt(PANEL_MODE_9).putInt(PANEL_MODE_9); // the modes, the current one and the preferred one
        body.putInt(0); // the color mode
        for (int i = 0; i < (systemVersion < 8 ? 1 : 2); i++) {
            body.putInt(0).putInt(0).putInt(Screen.WIDTH).putInt(Screen.HEIGHT); // the bounds and the frame
        }
        body.putInt(0).putInt(0); // the size of a virtual mode
        body.putInt(0); // external, overscanned, can be cloned, is cloned, allows virtual modes
        body.putInt(0); // a tag
        if (systemVersion >= 9) {
            body.putInt(0).putFloat(1); // the process it is for, and how much of the width is seen
        }
        body.putFloat(1).putInt(1); // how much of it is seen, without an adjustment
        body.putDouble(Screen.FRAME_DURATION);
        return request.createReply(false, body.array(), Collections.emptyList());
    }

}
