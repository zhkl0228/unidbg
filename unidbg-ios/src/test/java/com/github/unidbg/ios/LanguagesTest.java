package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.ipa.EmulatorConfigurator;
import com.github.unidbg.ios.ipa.IpaLoader64;
import com.github.unidbg.ios.ipa.LoadedIpa;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.io.FileUtils;
import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

/**
 * The language and the region of the guest, which are those of the host, and what goes with the version of the system. The program is
 * src/test/native/languages.m.
 */
public class LanguagesTest {

    private static final String HELLO = "\u4f60\u597d", FAILED = "\u672a\u80fd\u5b8c\u6210\u64cd\u4f5c\u3002\uff08NSURLErrorDomain\u9519\u8bef-1001\u3002\uff09";
    private static final File BINARIES = new File("src/test/resources/example_binaries");

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private final BackendFactory[] factories = AbstractNativeTest.backendFactories(); // the class sets a locale too, so before those of the tests
    private final Locale locale = Locale.getDefault();

    @After
    public void restoreLocale() {
        Locale.setDefault(locale);
    }

    private static String report(Emulator<?> emulator, Module module) {
        UnidbgPointer report = UnidbgPointer.pointer(emulator, module.callFunction(emulator, "_system_report").longValue());
        assertNotNull(report);
        return report.getString(0);
    }

    private void checkApp(Locale locale, String systemVersion, String... lines) throws IOException {
        Locale.setDefault(locale);
        File ipa = folder.newFile();
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(ipa.toPath()))) {
            add(zip, "Info.plist", ("<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>languages</string>" +
                    "<key>CFBundleIdentifier</key><string>com.github.unidbg.test</string><key>CFBundleVersion</key><string>1</string></dict></plist>").getBytes(StandardCharsets.UTF_8));
            add(zip, "languages", FileUtils.readFileToByteArray(new File(BINARIES, "languages")));
            add(zip, "en.lproj/Localizable.strings", "\"hello\" = \"Hello\";".getBytes(StandardCharsets.UTF_8));
            add(zip, "zh-Hans.lproj/Localizable.strings", ("\"hello\" = \"" + HELLO + "\";").getBytes(StandardCharsets.UTF_8));
        }
        for (BackendFactory factory : factories) {
            IpaLoader64 loader = new IpaLoader64(ipa, folder.newFolder());
            loader.addBackendFactory(factory);
            LoadedIpa loaded = loader.load(new EmulatorConfigurator() {
                @Override
                public void configure(Emulator<DarwinFileIO> emulator, String executableBundlePath, File rootDir, String bundleIdentifier) {
                    ((MachOLoader) emulator.getMemory()).setSystemVersion(systemVersion);
                }
                @Override
                public void onExecutableLoaded(Emulator<DarwinFileIO> emulator, MachOModule executable) {
                }
            });
            try (Emulator<DarwinFileIO> emulator = loaded.getEmulator()) {
                assertEquals(String.join("\n", lines), report(emulator, loaded.getExecutable()));
            }
        }
    }

    private static void add(ZipOutputStream zip, String name, byte[] data) throws IOException {
        zip.putNextEntry(new ZipEntry("Payload/Test.app/" + name));
        zip.write(data);
        zip.closeEntry();
    }

    @Test
    public void simplifiedChinese() throws IOException {
        checkApp(Locale.SIMPLIFIED_CHINESE, "17.4.1", "zh-Hans-CN", "zh-Hans-CN", "zh_CN zh CN", "zh-Hans", HELLO, FAILED,
                "Version 17.4.1 (Build 21E236) 21E236 23.4.0");
    }

    /** Without the region, as before iOS 9. */
    @Test
    public void olderSystem() throws IOException {
        checkApp(Locale.SIMPLIFIED_CHINESE, "7.1.2", "zh-Hans", "zh-Hans", "zh_CN zh CN", "zh-Hans", HELLO, FAILED,
                "Version 7.1.2 (Build 11D257) 11D257 14.0.0");
    }

    @Test
    public void english() throws IOException {
        checkApp(Locale.US, "26.1", "en-US", "en-US", "en_US en US", "en", "Hello",
                "The operation couldn\u2019t be completed. (NSURLErrorDomain error -1001.)", "Version 26.1 (Build 23B85) 23B85 25.1.0");
    }

    /** A host without a region. The app does not have the language. */
    @Test
    public void otherLanguage() throws IOException {
        checkApp(new Locale("fr"), "9.3.5", "fr-US", "fr-US", "fr_US fr US", "en", "Hello",
                "The operation couldn\u2019t be completed. (NSURLErrorDomain error -1001.)", "Version 9.3.5 (Build 13G36) 13G36 15.6.0");
    }

    @Test
    public void library() throws IOException {
        Locale.setDefault(Locale.TRADITIONAL_CHINESE);
        for (BackendFactory factory : factories) {
            try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                emulator.getMemory().setLibraryResolver(new DarwinResolver());
                ((MachOLoader) emulator.getMemory()).setSystemVersion("18.6.2");
                Module module = emulator.getMemory().load(new File(BINARIES, "liblanguages.dylib"));
                assertEquals(String.join("\n", "zh-Hant-TW", "zh-Hant-TW", "zh_TW zh TW", "en", "hello",
                        "The operation couldn\u2019t be completed. (NSURLErrorDomain error -1001.)", "Version 18.6.2 (Build 22G100) 22G100 24.6.0"), report(emulator, module));
            }
        }
    }

}
