package com.github.unidbg.ios.firmware;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What the emulator reads of a system: the libraries, nearly all of which are in the first file, and their resources. There are no
 * links among them, as Windows has none for everybody.
 */
final class Selection {

    static final String CACHE_DIRECTORY = "System/Library/Caches/com.apple.dyld";
    private static final String CACHE = "dyld_shared_cache_arm64";

    private static final String[] PATHS = {
            CACHE_DIRECTORY + "/" + CACHE,
            Firmware.SYSTEM_VERSION,
            "System/Library/ColorSync",
            "System/Library/CoreServices/CoreGlyphs.bundle", // the symbols of UIImage since iOS 13, and since iOS 17 in SFSymbols
            "System/Library/CoreServices/CoreGlyphsPrivate.bundle", // those that only UIKit itself shows
            "System/Library/CoreServices/MobileCoreTypes.bundle",
            "System/Library/CoreServices/SpringBoard.app/US.uchr", // the keyboard that the system begins with
            "System/Library/CoreServices/SystemVersion.bundle",
            "System/Library/Fonts",
            "System/Library/Frameworks",
            "System/Library/KeyboardLayouts",
            "System/Library/LinguisticData/Cyrl", // what is typed is looked at; all the languages have 600 MB
            "System/Library/LinguisticData/Info.plist",
            "System/Library/LinguisticData/Latn",
            "System/Library/LinguisticData/RequiredAssets_en.bundle",
            "System/Library/LinguisticData/en",
            "System/Library/LinguisticData/zh",
            "System/Library/PrivateFrameworks/BackBoardServices.framework", // these are the ones that UIKit needs
            "System/Library/PrivateFrameworks/CoreNLP.framework",
            "System/Library/PrivateFrameworks/CorePhoneNumbers.framework",
            "System/Library/PrivateFrameworks/FontServices.framework",
            "System/Library/PrivateFrameworks/LanguageModeling.framework",
            "System/Library/PrivateFrameworks/Lexicon.framework",
            "System/Library/PrivateFrameworks/ManagedConfiguration.framework",
            "System/Library/PrivateFrameworks/MobileIcons.framework",
            "System/Library/PrivateFrameworks/SFSymbols.framework",
            "System/Library/PrivateFrameworks/TextInput.framework",
            "System/Library/PrivateFrameworks/TextInputUI.framework",
            "System/Library/PrivateFrameworks/UIFoundation.framework",
            "System/Library/PrivateFrameworks/UIKitCore.framework", // what UIKit.framework has before iOS 12
            "System/Library/Security",
            "System/Library/SystemConfiguration",
            "System/Library/TextInput/TextInput_emoji.bundle",
            "System/Library/TextInput/TextInput_en.bundle",
            "System/Library/TextInput/TextInput_intl.bundle",
            "usr/lib", // a few libraries are not in the cache
            "usr/share",
    };

    private static final String[] CRYPTEX_PATHS = {
            CACHE_DIRECTORY + "/" + CACHE,
            "System/Library/Frameworks", // those of Safari
            "usr/lib",
    };

    private static final String TIME_ZONES = "usr/share/zoneinfo.default";

    private final Map<String, String> sources = new LinkedHashMap<>(); // of the targets

    private Selection(String[] paths) {
        for (String path : paths) {
            add(path, path);
        }
    }

    Selection() {
        this(PATHS);
        add("private/etc", "etc");
        add(TIME_ZONES, "usr/share/zoneinfo"); // where a device looks for them: an update of them would be there
        add(TIME_ZONES, "var/db/timezone/zoneinfo");
    }

    /**
     * What is in the image of the libraries, not in that of the system. Such a cryptex also says which version it is.
     */
    static Selection ofCryptex() {
        return new Selection(CRYPTEX_PATHS);
    }

    /**
     * @param source a file or a directory of the system
     */
    void add(String source, String target) {
        sources.put(target, source);
    }

    /**
     * Since iOS 15 the cache has more files, and that of a device from the A12 on is for arm64e. The file with the names of what the
     * libraries do not export is left out.
     *
     * @param names of the files in its directory
     */
    void addCacheFiles(List<String> names) {
        for (String name : names) {
            if (name.startsWith(CACHE) && !name.endsWith(".symbols")) {
                String path = CACHE_DIRECTORY + "/" + name;
                add(path, path);
            }
        }
    }

    /**
     * @return what tells whether files that were unpacked before are those of today
     */
    static String describe() {
        return String.join("\n", new Selection().sources.keySet());
    }

    /**
     * @return the sources by their targets
     */
    Map<String, String> getSources() {
        return Collections.unmodifiableMap(sources);
    }

    /**
     * @return where a file of the system goes, which is nowhere for most of them
     */
    List<String> getTargets(String file) {
        List<String> targets = new ArrayList<>();
        sources.forEach((target, source) -> {
            if (file.equals(source) || file.startsWith(source + "/")) {
                targets.add(target + file.substring(source.length()));
            }
        });
        return targets;
    }

}
