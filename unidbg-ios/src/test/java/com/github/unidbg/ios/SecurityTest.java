package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;

/**
 * The keychain and the evaluation of certificates, which Security leaves to securityd. The functions are in
 * src/test/native/security.m.
 */
public class SecurityTest extends AbstractNativeTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    public SecurityTest() {
        super("libsecurity.dylib");
    }

    @Override
    void configure(DarwinApp.Builder builder, BackendFactory factory) {
        builder.setRootDir(new File(folder.getRoot(), factory.getClass().getSimpleName()));
    }

    @Test
    public void items() throws IOException {
        check("security_items", "security_references", "security_updates", "security_queries", "security_classes");
    }

    /**
     * A second process with the same files finds what the first one has added.
     */
    @Test
    public void kept() throws IOException {
        check("security_keep");
        check("security_kept");
    }

    @Test
    public void trust() throws IOException {
        check("security_chains", "security_hosts");
    }

}
