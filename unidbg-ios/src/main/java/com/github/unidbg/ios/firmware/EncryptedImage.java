package com.github.unidbg.ios.firmware;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.firmware.Storage;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.io.IOUtils;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * An image that is encrypted, as since iOS 18: an Apple Encrypted Archive, whose segments of a megabyte are packed and encrypted one by
 * one. Apple gives everybody the key that its own key is encrypted with, at an address that the image has.
 */
final class EncryptedImage implements Storage {

    static final int SIGNATURE = 0x41454131; // AEA1

    private static final int PROFILE = 1; // hkdf_sha256_aesctr_hmac__symmetric__none
    private static final int LZFSE = 'e';
    private static final int SHA256 = 2;

    private static final int HASH_SIZE = 32;
    private static final int ROOT_HEADER_SIZE = 48;
    private static final int SEGMENT_HEADER_SIZE = 8 + HASH_SIZE; // both sizes and the hash of the content

    private static final class Segment {
        private final long offset;
        private final int packedSize;
        private final int size;
        private final byte[] keys;
        private final byte[] mac;
        private Segment(long offset, int packedSize, int size, byte[] keys, byte[] mac) {
            this.offset = offset;
            this.packedSize = packedSize;
            this.size = size;
            this.keys = keys;
            this.mac = mac;
        }
    }

    private final Storage storage;
    private final long length;
    private final int segmentSize;
    private final Segment[] segments;

    EncryptedImage(Storage storage) throws IOException {
        this.storage = storage;
        ByteBuffer header = storage.read(0, 12).order(ByteOrder.LITTLE_ENDIAN);
        if (header.getInt(4) != PROFILE) {
            throw new IOException("Encrypted archive with the profile 0x" + Integer.toHexString(header.getInt(4)));
        }
        byte[] fields = storage.read(12, header.getInt(8)).array();
        long offset = 12 + fields.length;
        byte[] salt = readBytes(offset, HASH_SIZE), rootMac = readBytes(offset + HASH_SIZE, HASH_SIZE), root = readBytes(offset + 2 * HASH_SIZE, ROOT_HEADER_SIZE);
        offset += 2 * HASH_SIZE + ROOT_HEADER_SIZE;
        byte[] clusterMac = readBytes(offset, HASH_SIZE);
        offset += HASH_SIZE;
        try {
            byte[] key = derive(readKey(getValues(fields)), salt, getInfo("AEA_AMK", PROFILE), HASH_SIZE);
            ByteBuffer info = ByteBuffer.wrap(decrypt(derive(key, null, getBytes("AEA_RHEK"), KEYS_SIZE), root, concat(clusterMac, fields), rootMac)).order(ByteOrder.LITTLE_ENDIAN);
            this.length = info.getLong();
            info.getLong(); // the length of the archive
            this.segmentSize = info.getInt();
            int clusterSize = info.getInt();
            int compression = info.get(), checksum = info.get();
            if (compression != LZFSE || checksum != SHA256) {
                throw new IOException("Encrypted archive with the compression " + compression + " and the checksum " + checksum);
            }
            this.segments = new Segment[(int) ((length + segmentSize - 1) / segmentSize)];
            for (int first = 0, cluster = 0; first < segments.length; first += clusterSize, cluster++) {
                byte[] headers = readBytes(offset, clusterSize * SEGMENT_HEADER_SIZE);
                offset += headers.length;
                byte[] macs = readBytes(offset, HASH_SIZE + clusterSize * HASH_SIZE); // that of the next cluster, then those of the segments
                offset += macs.length;
                byte[] clusterKey = derive(key, null, getInfo("AEA_CK", cluster), HASH_SIZE);
                ByteBuffer sizes = ByteBuffer.wrap(decrypt(derive(clusterKey, null, getBytes("AEA_CHEK"), KEYS_SIZE), headers, macs, clusterMac)).order(ByteOrder.LITTLE_ENDIAN);
                for (int i = 0; i < clusterSize && first + i < segments.length; i++) {
                    int size = sizes.getInt(i * SEGMENT_HEADER_SIZE), packedSize = sizes.getInt(i * SEGMENT_HEADER_SIZE + 4);
                    int mac = HASH_SIZE + i * HASH_SIZE;
                    segments[first + i] = new Segment(offset, packedSize, size, derive(clusterKey, null, getInfo("AEA_SK", i), KEYS_SIZE), Arrays.copyOfRange(macs, mac, mac + HASH_SIZE));
                    offset += packedSize;
                }
                clusterMac = Arrays.copyOf(macs, HASH_SIZE);
            }
        } catch (GeneralSecurityException e) {
            throw new IOException("Decrypt the image with " + new String(fields, StandardCharsets.ISO_8859_1), e);
        }
    }

    private byte[] readBytes(long position, int length) throws IOException {
        return storage.read(position, length).array();
    }

    /**
     * @return the values by their names
     */
    private static Map<String, String> getValues(byte[] fields) {
        ByteBuffer buffer = ByteBuffer.wrap(fields).order(ByteOrder.LITTLE_ENDIAN);
        Map<String, String> values = new HashMap<>();
        while (buffer.hasRemaining()) {
            byte[] field = new byte[buffer.getInt() - 4];
            buffer.get(field);
            String[] parts = new String(field, StandardCharsets.UTF_8).split("\0");
            values.put(parts[0], parts[1]);
        }
        return values;
    }

    // --- the key of the archive, which is encrypted for the one at an address (HPKE of RFC 9180, with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM)

    private static final byte[] KEM = {'K', 'E', 'M', 0, 0x10};
    private static final byte[] SUITE = {'H', 'P', 'K', 'E', 0, 0x10, 0, 1, 0, 2};
    private static final int POINT_SIZE = 65; // 4, x and y

    private static byte[] readKey(Map<String, String> values) throws IOException, GeneralSecurityException {
        JSONObject response = JSON.parseObject(values.get("com.apple.wkms.fcs-response"));
        byte[] sender = Base64.getDecoder().decode(response.getString("enc-request")), wrapped = Base64.getDecoder().decode(response.getString("wrapped-key"));
        String pem;
        try (InputStream in = new URL(values.get("com.apple.wkms.fcs-key-url")).openStream()) {
            pem = IOUtils.toString(in, StandardCharsets.US_ASCII);
        }
        String[] lines = pem.trim().split("\n");
        byte[] encoded = Base64.getDecoder().decode(String.join("", Arrays.copyOfRange(lines, 1, lines.length - 1)));

        KeyFactory factory = KeyFactory.getInstance("EC");
        ECPrivateKey privateKey = (ECPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
        ECPoint point = new ECPoint(new BigInteger(1, Arrays.copyOfRange(sender, 1, 33)), new BigInteger(1, Arrays.copyOfRange(sender, 33, POINT_SIZE)));
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(privateKey);
        agreement.doPhase(factory.generatePublic(new ECPublicKeySpec(point, privateKey.getParams())), true);

        byte[] receiver = Arrays.copyOfRange(encoded, encoded.length - POINT_SIZE, encoded.length); // its public key ends it
        byte[] shared = expand(extract(null, KEM, "eae_prk", agreement.generateSecret()), KEM, "shared_secret", concat(sender, receiver), HASH_SIZE);
        byte[] context = concat(new byte[]{0}, extract(null, SUITE, "psk_id_hash", new byte[0]), extract(null, SUITE, "info_hash", new byte[0]));
        byte[] secret = extract(shared, SUITE, "secret", new byte[0]);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(expand(secret, SUITE, "key", context, HASH_SIZE), "AES"),
                new GCMParameterSpec(128, expand(secret, SUITE, "base_nonce", context, 12)));
        return cipher.doFinal(wrapped);
    }

    /**
     * LabeledExtract
     */
    private static byte[] extract(byte[] salt, byte[] suite, String label, byte[] key) throws GeneralSecurityException {
        return extract(salt, concat(LABEL, suite, getBytes(label), key));
    }

    /**
     * LabeledExpand
     */
    private static byte[] expand(byte[] key, byte[] suite, String label, byte[] info, int size) throws GeneralSecurityException {
        return expand(key, concat(new byte[]{(byte) (size >> 8), (byte) size}, LABEL, suite, getBytes(label), info), size);
    }

    private static final byte[] LABEL = getBytes("HPKE-v1");

    // --- the keys of its parts (HKDF of RFC 5869 with SHA-256)

    private static final int KEYS_SIZE = 80; // for the MAC, for AES, and the counter to begin with

    private static byte[] derive(byte[] key, byte[] salt, byte[] info, int size) throws GeneralSecurityException {
        return expand(extract(salt, key), info, size);
    }

    private static byte[] extract(byte[] salt, byte[] key) throws GeneralSecurityException {
        return authenticate(salt == null ? new byte[HASH_SIZE] : salt, key);
    }

    private static byte[] expand(byte[] key, byte[] info, int size) throws GeneralSecurityException {
        byte[] result = {}, block = {};
        for (byte i = 1; result.length < size; i++) {
            block = authenticate(key, block, info, new byte[]{i});
            result = concat(result, block);
        }
        return Arrays.copyOf(result, size);
    }

    private static byte[] authenticate(byte[] key, byte[]... parts) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] part : parts) {
            mac.update(part);
        }
        return mac.doFinal();
    }

    private static byte[] getBytes(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * @param number is little-endian
     */
    private static byte[] getInfo(String label, int number) {
        return concat(getBytes(label), ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(number).array());
    }

    private static byte[] concat(byte[]... parts) {
        ByteBuffer buffer = ByteBuffer.allocate(Arrays.stream(parts).mapToInt(part -> part.length).sum());
        for (byte[] part : parts) {
            buffer.put(part);
        }
        return buffer.array();
    }

    /**
     * @param keys     as {@link #KEYS_SIZE} tells
     * @param context  what belongs to the data without being encrypted
     * @param expected the MAC of both
     */
    private static byte[] decrypt(byte[] keys, byte[] data, byte[] context, byte[] expected) throws IOException, GeneralSecurityException {
        byte[] mac = authenticate(Arrays.copyOf(keys, HASH_SIZE), context, data, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(context.length).array());
        if (!Arrays.equals(mac, expected)) {
            throw new IOException("The MAC of " + data.length + " bytes is " + Hex.encodeHexString(mac) + ", not " + Hex.encodeHexString(expected));
        }
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keys, HASH_SIZE, HASH_SIZE, "AES"), new IvParameterSpec(keys, 2 * HASH_SIZE, 16));
        return cipher.doFinal(data);
    }

    // --- the content

    @Override
    public long getLength() {
        return length;
    }

    @Override
    public ByteBuffer read(long position, int length) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(length);
        while (buffer.hasRemaining()) {
            long next = position + buffer.position();
            int start = (int) (next % segmentSize);
            byte[] content = readSegment((int) (next / segmentSize));
            buffer.put(content, start, Math.min(buffer.remaining(), content.length - start));
        }
        buffer.flip();
        return buffer;
    }

    @Override
    public long getStoredSize(long position, int length) {
        long size = 0;
        for (int i = (int) (position / segmentSize); (long) i * segmentSize < position + length; i++) {
            size += segments[i].packedSize;
        }
        return size;
    }

    private byte[] readSegment(int index) throws IOException {
        Segment segment = segments[index];
        try {
            byte[] content = decrypt(segment.keys, readBytes(segment.offset, segment.packedSize), new byte[0], segment.mac);
            return segment.packedSize == segment.size ? content : Lzfse.unpack(content, segment.size); // what would not get smaller is there as it is
        } catch (IOException | GeneralSecurityException e) {
            throw new IOException("Read the segment " + index + " with " + segment.packedSize + " bytes for " + segment.size + " at " + segment.offset, e);
        }
    }

    @Override
    public void close() throws IOException {
        storage.close();
    }

}
