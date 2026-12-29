package com.github.unidbg.frida;

import com.github.unidbg.firmware.UnpackedDirectory;
import com.github.unidbg.firmware.ZipArchive;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;
import java.util.function.Supplier;

/**
 * What gives a script <code>Java</code>, <code>ObjC</code> and <code>Swift</code>, which the gadget has not had since Frida 17: the bridges
 * of the tools of Frida, which have them ready for the script that they run. They are downloaded when a script first uses one.
 */
final class FridaBridges {

    private static final String[] NAMES = {"Java", "ObjC", "Swift"};
    private static final String PATH = "/frida/bridges/"; // of the guest

    /**
     * What frida-compile makes of several files begins with this. A bridge among them is imported there.
     */
    private static final String BUNDLE = "\uD83D\uDCE6";
    private static final byte BYTECODE = 2;

    private final Supplier<String> toolsUrl;

    /**
     * @param toolsUrl gives the URL of the archive of the tools
     */
    FridaBridges(Supplier<String> toolsUrl) {
        this.toolsUrl = toolsUrl;
    }

    /**
     * @param setup JavaScript that runs before the script. One that brings its own bridges has nothing in common with it
     * @return the script, whose lines keep their numbers, with the bridges
     */
    static byte[] addTo(byte[] script, String setup) {
        String source = new String(script, StandardCharsets.UTF_8);
        if (script[0] == BYTECODE || source.startsWith(BUNDLE)) {
            return script;
        }
        String getters = "for (const name of [\"" + String.join("\", \"", NAMES) + "\"].filter(name => !(name in globalThis))) { Object.defineProperty(globalThis, name, { enumerable: true, configurable: true, get() { " +
                "const path = \"" + PATH + "\" + name.toLowerCase() + \".js\"; " +
                "return Script.evaluate(path, `(function () { ${File.readAllText(path)}\\nObject.defineProperty(globalThis, \"${name}\", { value: bridge });\\nreturn bridge; })();`); } }); } ";
        return (getters + setup + source).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * @param path that the guest opens
     * @return null for a path that is none of a bridge
     */
    byte[] read(String path) {
        if (!path.startsWith(PATH)) {
            return null;
        }
        String url = toolsUrl.get();
        String tools = url.substring(url.lastIndexOf('/') + 1, url.indexOf("-py3")); // such as frida_tools-14.13.2
        UnpackedDirectory directory = new UnpackedDirectory("frida/" + tools, "the bridges of " + tools, String.join(" ", NAMES), (storage, target, image, action) -> {
            Files.createDirectories(target);
            ZipArchive archive = new ZipArchive(storage);
            for (String name : NAMES) {
                String file = name.toLowerCase(Locale.ROOT) + ".js";
                Files.write(target.resolve(file), archive.read("frida_tools/bridges/" + file));
            }
        });
        try {
            return FileUtils.readFileToByteArray(new File(directory.download(url), path.substring(PATH.length())));
        } catch (IOException e) {
            throw new UncheckedIOException("Read the bridge " + path, e);
        }
    }

}
