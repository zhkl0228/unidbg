package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;

/**
 * What systems after iOS 7.1 added to Security: operations with keys, what a trust says of its errors, access controls and the
 * items that they protect. The functions are in src/test/native/newer_security.m.
 */
public class NewerSecurityTest extends AbstractNativeTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    public NewerSecurityTest() {
        super("libnewer_security.dylib");
    }

    @Override
    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        return DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).setRootDir(new File(folder.getRoot(), factory.getClass().getSimpleName())).build();
    }

    /**
     * The results of each algorithm are made without Apple's code.
     */
    @Test
    public void keys() throws IOException {
        check("newer_keys", "newer_key_data", "newer_signatures", "newer_encryption", "newer_exchanges");
    }

    @Test
    public void certificates() throws IOException {
        check("newer_certificates", "newer_trust", "newer_errors");
    }

    /**
     * A second process with the same files finds the items with their access controls.
     */
    @Test
    public void accessControls() throws IOException {
        check("newer_access_controls", "newer_enclave", "newer_items", "newer_context");
        check("newer_kept");
    }

}
