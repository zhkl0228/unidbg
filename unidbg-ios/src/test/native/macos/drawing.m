#import <AppKit/AppKit.h>

int main(void) {
    @autoreleasepool {
        NSColor *color = [NSColor colorWithSRGBRed:1 green:0.5 blue:0 alpha:1];
        NSBitmapImageRep *bitmap = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL pixelsWide:16 pixelsHigh:16 bitsPerSample:8 samplesPerPixel:4
            hasAlpha:YES isPlanar:NO colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:0 bitsPerPixel:0];
        [NSGraphicsContext saveGraphicsState];
        [NSGraphicsContext setCurrentContext:[NSGraphicsContext graphicsContextWithBitmapImageRep:bitmap]];
        [color set];
        NSRectFill(NSMakeRect(0, 0, 8, 16));
        [NSGraphicsContext restoreGraphicsState];
        for (int x = 3; x < 16; x += 9) {
            NSUInteger pixel[4];
            [bitmap getPixel:pixel atX:x y:3];
            printf("pixel %lu %lu %lu %lu\n", pixel[0], pixel[1], pixel[2], pixel[3]);
        }
        NSAttributedString *text = [[NSAttributedString alloc] initWithString:@"text" attributes:@{NSFontAttributeName: [NSFont systemFontOfSize:13]}];
        printf("size %.3f %.3f\n", text.size.width, text.size.height);
        NSData *png = [bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
        printf("png %d\n", [[NSImage alloc] initWithData:png].size.width == 16);
    }
    return 0;
}
