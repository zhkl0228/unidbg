package com.github.unidbg.ios.firmware;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * What a disk image has the files in.
 */
interface Volume {

    VolumeFile getRoot() throws IOException;

    static Volume open(DiskImage image) throws IOException {
        ByteBuffer signature = image.read(HfsVolume.HEADER_OFFSET, 2);
        String text = StandardCharsets.US_ASCII.decode(signature).toString();
        return HfsVolume.SIGNATURES.contains(text) ? new HfsVolume(image) : new ApfsVolume(image);
    }

}
