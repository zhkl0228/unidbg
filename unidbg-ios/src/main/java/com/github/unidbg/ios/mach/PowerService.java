package com.github.unidbg.ios.mach;

import com.github.unidbg.ios.iokit.Battery;
import com.github.unidbg.ios.iokit.Registry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;

/**
 * powerd, which IOKit of a firmware asks about the battery. The requests are those of powermanagement.defs.
 */
public final class PowerService implements MachService {

    private static final Logger log = LoggerFactory.getLogger(PowerService.class);

    public static final String SERVICE_NAME = "com.apple.PowerManagement.control";

    private static final int COPY_POWER_SOURCES = 73022;

    private final Supplier<Registry> registry;

    public PowerService(Supplier<Registry> registry) {
        this.registry = registry;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        if (request.id != COPY_POWER_SOURCES) {
            log.warn("powerd fails for an unknown request: {}", request);
            return request.createReply(Mach.MIG_BAD_ID);
        }
        byte[] sources = new Battery(registry.get()).describe().toXMLPropertyList().getBytes(StandardCharsets.UTF_8);
        return request.createReply(new byte[][]{sources}, sources.length, Mach.KERN_SUCCESS);
    }

}
