package com.github.unidbg.linux.android.dvm.apk;

import net.dongliu.apk.parser.bean.ApkMeta;
import net.dongliu.apk.parser.bean.ApkSigner;
import net.dongliu.apk.parser.bean.CertificateMeta;
import net.dongliu.apk.parser.struct.AndroidConstants;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

class ApkFile implements Apk {

    private final File apkFile;

    ApkFile(File file) {
        this.apkFile = file;
    }

    /**
     * aapt2 writes a resource table without a package for an app that has no resources. apk-parser reads the first
     * package whatever the header says and fails, but does without the table where there is none.
     */
    private static class ManifestParser extends net.dongliu.apk.parser.ApkFile {
        ManifestParser(File apkFile) throws IOException {
            super(apkFile);
        }
        @Override
        public byte[] getFileData(String path) throws IOException {
            byte[] data = super.getFileData(path);
            if (data != null && AndroidConstants.RESOURCE_FILE.equals(path)) {
                int packageCount = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getInt(8);
                return packageCount == 0 ? null : data;
            }
            return data;
        }
    }

    private ApkMeta apkMeta;

    private ApkMeta getApkMeta() {
        if (apkMeta == null) {
            try (ManifestParser parser = new ManifestParser(apkFile)) {
                apkMeta = parser.getApkMeta();
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return apkMeta;
    }

    @Override
    public long getVersionCode() {
        Long versionCode = getApkMeta().getVersionCode();
        return versionCode == null ? 0L : versionCode; // as for Android, a manifest need not have one
    }

    @Override
    public String getVersionName() {
        return getApkMeta().getVersionName();
    }

    @Override
    public int getTargetSdkVersion() {
        return getTargetSdkVersion(getApkMeta());
    }

    /**
     * Without it that is the oldest version the app runs on, and without that one the first there was.
     */
    static int getTargetSdkVersion(ApkMeta meta) {
        String version = meta.getTargetSdkVersion() == null ? meta.getMinSdkVersion() : meta.getTargetSdkVersion();
        return version == null ? 1 : Integer.parseInt(version);
    }

    @Override
    public String getManifestXml() {
        try (ManifestParser apkFile = new ManifestParser(this.apkFile)) {
            return apkFile.getManifestXml();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public byte[] openAsset(String fileName) {
        try (net.dongliu.apk.parser.ApkFile apkFile = new net.dongliu.apk.parser.ApkFile(this.apkFile)) {
            return apkFile.getFileData("assets/" + fileName);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private CertificateMeta[] signatures;

    @Override
    public CertificateMeta[] getSignatures() {
        if (signatures != null) {
            return signatures;
        }

        List<CertificateMeta> v1Signatures = new ArrayList<>(10);
        try (net.dongliu.apk.parser.ApkFile apkFile = new net.dongliu.apk.parser.ApkFile(this.apkFile)) {
            for (ApkSigner signer : apkFile.getApkSingers()) {
                v1Signatures.addAll(signer.getCertificateMetas());
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (CertificateException ignored) { // No v1 signature
        }

        if (!v1Signatures.isEmpty()) {
            this.signatures = v1Signatures.toArray(new CertificateMeta[0]);
        } else {
            this.signatures = ApkSigningBlockParser.parse(this.apkFile);
        }
        return this.signatures;
    }

    private PackageId packageId;

    private PackageId getPackageId() {
        if (packageId == null) {
            packageId = PackageId.read(this);
        }
        return packageId;
    }

    @Override
    public String getPackageName() {
        PackageId id = getPackageId();
        return id == null ? null : id.packageName;
    }

    @Override
    public String getSplitName() {
        PackageId id = getPackageId();
        return id == null ? null : id.splitName;
    }

    @Override
    public File getFile() {
        return apkFile;
    }

    @Override
    public byte[] getFileData(String path) {
        try (net.dongliu.apk.parser.ApkFile apkFile = new net.dongliu.apk.parser.ApkFile(this.apkFile)) {
            return apkFile.getFileData(path);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public List<String> list(String directory) {
        String prefix = directory + "/";
        try (ZipFile zip = new ZipFile(apkFile)) {
            return zip.stream().map(ZipEntry::getName).filter(name -> name.startsWith(prefix) && name.length() > prefix.length())
                    .map(name -> name.substring(prefix.length()).split("/")[0]).distinct().sorted().collect(Collectors.toList());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String toString() {
        return apkFile.getPath();
    }

}
