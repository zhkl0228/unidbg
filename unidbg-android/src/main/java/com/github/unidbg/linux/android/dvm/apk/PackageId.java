package com.github.unidbg.linux.android.dvm.apk;

import net.dongliu.apk.parser.exception.ParserException;
import net.dongliu.apk.parser.parser.BinaryXmlParser;
import net.dongliu.apk.parser.parser.XmlStreamer;
import net.dongliu.apk.parser.struct.AndroidConstants;
import net.dongliu.apk.parser.struct.resource.ResourceTable;
import net.dongliu.apk.parser.struct.xml.Attributes;
import net.dongliu.apk.parser.struct.xml.XmlCData;
import net.dongliu.apk.parser.struct.xml.XmlNamespaceEndTag;
import net.dongliu.apk.parser.struct.xml.XmlNamespaceStartTag;
import net.dongliu.apk.parser.struct.xml.XmlNodeEndTag;
import net.dongliu.apk.parser.struct.xml.XmlNodeStartTag;

import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

/**
 * What the splits of an app have in common, from the manifest element. The resource table is not needed for it,
 * so it is not read: it can be large, and those of protected apps are often broken on purpose.
 */
class PackageId implements XmlStreamer {

    private static final Logger log = LoggerFactory.getLogger(PackageId.class);

    /**
     * @return <code>null</code> without a manifest, or with one that is broken: the libraries can be loaded all the same
     */
    static PackageId read(Apk apk) {
        byte[] manifest = apk.getFileData(AndroidConstants.MANIFEST_FILE);
        if (manifest == null) {
            return null;
        }
        PackageId id = new PackageId();
        BinaryXmlParser parser = new BinaryXmlParser(ByteBuffer.wrap(manifest), new ResourceTable());
        parser.setLocale(Locale.US);
        parser.setXmlStreamer(id);
        try {
            parser.parse();
        } catch (ParserException e) {
            log.warn("Cannot read the manifest of {}, so its package is not known: {}", apk, Hex.encodeHexString(Arrays.copyOf(manifest, Math.min(manifest.length, 256))), e);
            return null;
        }
        return id;
    }

    String packageName;
    String splitName; // null for the base
    private String versionCode;

    boolean isSameApp(PackageId other) {
        return packageName.equals(other.packageName) && Objects.equals(versionCode, other.versionCode);
    }

    @Override
    public void onStartTag(XmlNodeStartTag tag) {
        if ("manifest".equals(tag.getName())) {
            Attributes attributes = tag.getAttributes();
            packageName = attributes.getString("package");
            splitName = attributes.getString("split");
            versionCode = attributes.getString("versionCode");
        }
    }

    @Override
    public void onEndTag(XmlNodeEndTag tag) {
    }

    @Override
    public void onCData(XmlCData data) {
    }

    @Override
    public void onNamespaceStart(XmlNamespaceStartTag tag) {
    }

    @Override
    public void onNamespaceEnd(XmlNamespaceEndTag tag) {
    }

}
