package com.github.unidbg.ios;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import java.io.IOException;

/**
 * Classes of a library that was linked for an older or a newer iOS. The functions are in src/test/native/objc_classes.m.
 */
@RunWith(Parameterized.class)
public class ObjcClassesTest extends AbstractNativeTest {

    @Parameterized.Parameters(name = "iOS {0}")
    public static Object[] versions() {
        return new Object[]{12, 13, 17};
    }

    public ObjcClassesTest(int version) {
        super("libobjc_classes_" + version + ".dylib");
    }

    @Test
    public void classes() throws IOException {
        check("objc_classes", "objc_methods", "objc_load");
    }

    @Test
    public void messages() throws IOException {
        check("objc_messages", "objc_newer_methods");
    }

    @Test
    public void categoriesAndProtocols() throws IOException {
        check("objc_categories", "objc_protocols");
    }

    /**
     * A library without Objective-C does not load the frameworks, so the one after it has to.
     */
    @Test
    public void afterPlainLibrary() throws IOException {
        loadedBefore = "libpthread_join.dylib";
        check("objc_newer_methods", "objc_classes");
    }

}
