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
    private static final int COPY_POWER_SOURCES_11 = 73023; // before iOS 12, which has lost a request
    private static final int COPY_POWER_SOURCES_9 = 73024; // before iOS 10, which has lost another one

    private final Supplier<Registry> registry;
    private final int copyPowerSources;

    /**
     * @param systemVersion the major version of the libraries
     */
    public PowerService(Supplier<Registry> registry, int systemVersion) {
        this.registry = registry;
        this.copyPowerSources = systemVersion < 10 ? COPY_POWER_SOURCES_9 : systemVersion < 12 ? COPY_POWER_SOURCES_11 : COPY_POWER_SOURCES;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        if (request.id != copyPowerSources) {
            log.warn("powerd fails for an unknown request: {}", request);
            return request.createReply(Mach.MIG_BAD_ID);
        }
        byte[] sources = new Battery(registry.get()).describe().toXMLPropertyList().getBytes(StandardCharsets.UTF_8);
        return request.createReply(new byte[][]{sources}, sources.length, Mach.KERN_SUCCESS);
    }

}
