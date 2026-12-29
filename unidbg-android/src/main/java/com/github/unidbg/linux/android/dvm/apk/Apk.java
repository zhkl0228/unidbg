package com.github.unidbg.linux.android.dvm.apk;

import net.dongliu.apk.parser.bean.CertificateMeta;

import java.io.File;
import java.util.List;

public interface Apk {

    long getVersionCode();

    String getVersionName();

    String getManifestXml();

    /**
     * @return the version of Android that the app is made for, which the system behaves like in some ways
     */
    int getTargetSdkVersion();

    byte[] openAsset(String fileName);

    CertificateMeta[] getSignatures();

    String getPackageName();

    /**
     * @return the name of a split, such as <code>config.arm64_v8a</code>, null for the base of the app
     */
    String getSplitName();

    /**
     * @return the APK, or the directory with what was in one
     */
    File getFile();

    default File getParentFile() {
        return getFile().getAbsoluteFile().getParentFile();
    }

    byte[] getFileData(String path);

    /**
     * @param directory such as <code>lib/arm64-v8a</code>
     * @return the names of what is in it, in order: nothing when there is no such directory
     */
    List<String> list(String directory);

}
