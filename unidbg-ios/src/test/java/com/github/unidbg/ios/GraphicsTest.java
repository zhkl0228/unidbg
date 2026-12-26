package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * CoreGraphics and UIKit, as far as the stand-ins have them. The functions are in src/test/native/graphics.m.
 */
public class GraphicsTest extends AbstractNativeTest {

    public GraphicsTest() {
        super("libgraphics.dylib");
    }

    @Test
    public void geometry() throws IOException {
        check("cg_rects", "cg_values", "cg_transforms", "ui_geometry");
    }

    @Test
    public void colors() throws IOException {
        check("cg_colors", "ui_colors", "ui_traits");
    }

    @Test
    public void images() throws IOException {
        check("cg_images", "cg_draw", "cg_contexts", "ui_images", "ui_contexts");
    }

    @Test
    public void pasteboard() throws IOException {
        check("ui_pasteboard");
    }

    @Test
    public void device() throws IOException {
        check("ui_constants", "ui_device");
    }

}
