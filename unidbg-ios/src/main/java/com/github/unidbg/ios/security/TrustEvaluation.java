package com.github.unidbg.ios.security;

import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * Whether a chain of certificates is trusted: what SecTrustEvaluate asks securityd. The system trusts here what Java does. It
 * does not look for a revocation, and does not tell which certificates have an extended validation.
 */
final class TrustEvaluation {

    private static final Logger log = LoggerFactory.getLogger(TrustEvaluation.class);

    private static final long kSecTrustResultUnspecified = 4; // trusted, without the user having said so
    private static final long kSecTrustResultRecoverableTrustFailure = 5;
    private static final long kSecTrustResultFatalTrustFailure = 6;

    private static final long REFERENCE_DATE = Instant.parse("2001-01-01T00:00:00Z").toEpochMilli();

    private static final String SUBJECT_KEY_ID = "2.5.29.14";
    private static final String AUTHORITY_KEY_ID = "2.5.29.35";

    /**
     * The critical extensions that are understood: the usages of the key, other names, the constraints and the policies.
     */
    private static final Collection<String> KNOWN_EXTENSIONS = Arrays.asList(
            "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.32", "2.5.29.36", "2.5.29.37", "2.5.29.54");

    /**
     * What makes a chain fail for good, while the user may accept one with any other failure.
     */
    private static final Collection<String> FATAL_CHECKS = Arrays.asList("WeakKeySize", "WeakSignature");

    private static final Collection<String> BROKEN_HASHES = Arrays.asList("MD2", "MD4", "MD5");

    private static Set<X509Certificate> systemAnchors;

    private final List<X509Certificate> certificates;
    private final Set<X509Certificate> anchors;
    private final boolean anchorsOnly;
    private final List<?> policies;
    private final Date date;

    private final List<X509Certificate> chain = new ArrayList<>();
    private final List<Map<String, Object>> details = new ArrayList<>(); // what is wrong with each of the chain
    private final boolean trusted;

    TrustEvaluation(Map<String, Object> request) {
        this.certificates = parse((List<?>) request.get("certificates"));
        this.anchors = new HashSet<>(parse((List<?>) request.getOrDefault("anchors", Collections.emptyList())));
        this.anchorsOnly = request.get("anchorsOnly") == Boolean.TRUE;
        if (!anchorsOnly) {
            this.anchors.addAll(getSystemAnchors());
        }
        this.policies = (List<?>) request.get("policies");
        this.date = new Date(REFERENCE_DATE + (long) ((Double) request.get("verifyDate") * 1000));
        this.trusted = buildChain();
    }

    private static List<X509Certificate> parse(List<?> certificates) {
        List<X509Certificate> parsed = new ArrayList<>();
        for (Object certificate : certificates) {
            byte[] data = (byte[]) certificate;
            try {
                parsed.add((X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(data)));
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("Certificate " + Hex.encodeHexString(data), e);
            }
        }
        return parsed;
    }

    private static synchronized Set<X509Certificate> getSystemAnchors() {
        if (systemAnchors == null) {
            systemAnchors = new HashSet<>();
            try {
                TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                factory.init((KeyStore) null);
                for (TrustManager manager : factory.getTrustManagers()) {
                    systemAnchors.addAll(Arrays.asList(((X509TrustManager) manager).getAcceptedIssuers()));
                }
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }
        return systemAnchors;
    }

    /**
     * Goes from the first certificate to who has issued it, as far as that is known.
     *
     * @return whether it ends at one that is trusted
     */
    private boolean buildChain() {
        X509Certificate next = certificates.get(0);
        while (next != null) {
            chain.add(next);
            details.add(new LinkedHashMap<>());
            if (anchors.contains(next)) {
                return true;
            }
            next = findIssuer(next);
        }
        return false;
    }

    private X509Certificate findIssuer(X509Certificate certificate) {
        List<X509Certificate> candidates = new ArrayList<>(anchors);
        candidates.addAll(certificates);
        for (X509Certificate candidate : candidates) {
            if (candidate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal()) && !chain.contains(candidate) && isSignedBy(certificate, candidate)) {
                return candidate;
            }
        }
        return null;
    }

    private static boolean isSignedBy(X509Certificate certificate, X509Certificate issuer) {
        try {
            certificate.verify(issuer.getPublicKey());
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * @param noIssuer what fails for a chain that ends at a certificate whose issuer is not known
     */
    Map<String, Object> evaluate(String noIssuer) {
        if (!trusted) {
            int last = chain.size() - 1;
            fail(isSelfSigned(chain.get(last)) ? "AnchorTrusted" : noIssuer, last);
        }
        for (int i = 1; i < getIssuerCount(); i++) {
            boolean[] usage = chain.get(i).getKeyUsage();
            if (usage != null && !usage[5]) { // keyCertSign
                fail("KeyUsage", i);
            }
        }
        for (Object policy : policies) {
            Map<?, ?> options = (Map<?, ?>) ((List<?>) policy).get(1);
            options.forEach((name, value) -> check((String) name, value));
        }

        Map<String, Object> reply = new LinkedHashMap<>();
        List<Object> encoded = new ArrayList<>();
        for (X509Certificate certificate : chain) {
            try {
                encoded.add(certificate.getEncoded());
            } catch (CertificateEncodingException e) {
                throw new IllegalStateException(e);
            }
        }
        reply.put("chain", encoded);
        reply.put("info", DerPropertyList.encode(Collections.emptyMap()));
        reply.put("details", DerPropertyList.encode(details));
        reply.put("result", getResult());
        log.debug("evaluate chain={}, details={}", chain, details);
        return reply;
    }

    private long getResult() {
        if (details.stream().allMatch(Map::isEmpty)) {
            return kSecTrustResultUnspecified;
        }
        boolean fatal = details.stream().anyMatch(failed -> !Collections.disjoint(failed.keySet(), FATAL_CHECKS));
        return fatal ? kSecTrustResultFatalTrustFailure : kSecTrustResultRecoverableTrustFailure;
    }

    private static boolean isSelfSigned(X509Certificate certificate) {
        return certificate.getSubjectX500Principal().equals(certificate.getIssuerX500Principal()) && isSignedBy(certificate, certificate);
    }

    /**
     * @return the end of the certificates that have to be of an authority: the trusted one is as it is
     */
    private int getIssuerCount() {
        return trusted ? chain.size() - 1 : chain.size();
    }

    private void fail(String check, int index) {
        details.get(index).put(check, false);
    }

    private void requireOfLeaf(String check, boolean passed) {
        if (!passed) {
            fail(check, 0);
        }
    }

    /**
     * @param name of an option of a policy
     */
    private void check(String name, Object value) {
        X509Certificate leaf = chain.get(0);
        int last = chain.size() - 1;
        switch (name) {
            case "CriticalExtensions":
                for (int i = 0; i <= last; i++) {
                    Set<String> critical = chain.get(i).getCriticalExtensionOIDs();
                    if (critical != null && !KNOWN_EXTENSIONS.containsAll(critical)) {
                        fail(name, i);
                    }
                }
                break;
            case "ValidLeaf":
                checkValidity(name, 0, 0);
                break;
            case "ValidIntermediates":
                checkValidity(name, 1, last - 1);
                break;
            case "ValidRoot":
                checkValidity(name, last, last);
                break;
            case "TemporalValidity": // which is one check for all of them later
                checkValidity(name, 0, last);
                break;
            case "WeakLeaf": // iOS 10 has three checks for them
                failIf(name, 0, 1, TrustEvaluation::hasWeakKey);
                break;
            case "WeakIntermediates":
                failIf(name, 1, last, TrustEvaluation::hasWeakKey);
                break;
            case "WeakRoot":
                failIf(name, last, last + 1, TrustEvaluation::hasWeakKey);
                break;
            case "WeakKeySize":
                failIf(name, 0, last + 1, TrustEvaluation::hasWeakKey);
                break;
            case "WeakSignature":
                failIf(name, 0, last + 1, certificate -> isHashedWith(certificate, BROKEN_HASHES) && !isSelfSigned(certificate));
                break;
            case "SystemTrustedWeakHash":
                if (isTrustedBySystem()) {
                    failIf(name, 0, last, certificate -> isHashedWith(certificate, BROKEN_HASHES) || isHashedWith(certificate, Collections.singleton("SHA1")));
                }
                break;
            case "SystemTrustedWeakKey":
                if (isTrustedBySystem()) {
                    failIf(name, 0, last, certificate -> !hasKeyOf(certificate, 2048, 224));
                }
                break;
            case "BasicConstraints":
            case "BasicContraints": // as it is written up to iOS 7
                checkConstraints(name);
                break;
            case "IdLinkage":
                for (int i = 0; i < last; i++) {
                    byte[] authority = getAuthorityKeyId(chain.get(i)), subject = getSubjectKeyId(chain.get(i + 1));
                    if (authority != null && subject != null && !Arrays.equals(authority, subject)) {
                        fail(name, i);
                    }
                }
                break;
            case "ExtendedKeyUsage":
                requireOfLeaf(name, isUsable(leaf, (List<?>) value));
                break;
            case "SSLHostname":
                requireOfLeaf(name, new HostnameMatcher(leaf).matches((String) value));
                break;
            case "KeyUsage":
                requireOfLeaf(name, ((List<?>) value).stream().anyMatch(bits -> hasUsage(leaf, ((Long) bits).intValue())));
                break;
            case "ServerAuthEKU": // which is stricter than ExtendedKeyUsage
                if (isTrustedBySystem()) {
                    failIf(name, 0, 1, certificate -> !getUsages(certificate).contains(SERVER_AUTHENTICATION));
                    failIf(name, 1, last, certificate -> !getUsages(certificate).isEmpty() && Collections.disjoint(getUsages(certificate), Arrays.asList(SERVER_AUTHENTICATION, ANY_USAGE)));
                } else if (leaf.getNotBefore().toInstant().isAfter(STRICT_USAGE_DATE)) {
                    requireOfLeaf(name, getUsages(leaf).contains(SERVER_AUTHENTICATION));
                }
                break;
            case "SystemTrustValidityPeriod":
                requireOfLeaf(name, !isTrustedBySystem() || isShortEnough(leaf, (List<?>) value));
                break;
            case "OtherTrustValidityPeriod":
                requireOfLeaf(name, isShortEnough(leaf, (List<?>) value));
                break;
            case "SignatureHashAlgorithms": { // that are not allowed
                List<String> hashes = ((List<?>) value).stream().map(hash -> ((String) hash).substring("SignatureDigest".length())).collect(Collectors.toList());
                failIf(name, 0, last + 1, certificate -> isHashedWith(certificate, hashes) && !isSelfSigned(certificate));
                break;
            }
            case "KeySize": {
                Map<?, ?> sizes = (Map<?, ?>) value; // by the kSecAttrKeyType*
                failIf(name, 0, last + 1, certificate -> !hasKeyOf(certificate, ((Long) sizes.get("42")).intValue(), ((Long) sizes.get("73")).intValue()));
                break;
            }
            case "UnparseableExtension": // Java does not read such a certificate at all
            case "DuplicateExtension":
            case "NonEmptySubject": // Java only reads a certificate without one when its other names are critical, which is allowed
            case "BlackListedLeaf": // single certificates of the past that Apple has put on a list
            case "GrayListedLeaf":
            case "QualifiedCertStatements":
            case "NoNetworkAccess": // to look for a revocation
            case "SystemTrustedCTRequired": // which only counts for a device that has a current list of the logs
                break;
            default:
                throw new UnsupportedOperationException("Unknown option of a policy: " + name + "=" + value);
        }
    }

    private static final String SERVER_AUTHENTICATION = "1.3.6.1.5.5.7.3.1";
    private static final String ANY_USAGE = "2.5.29.37.0";
    private static final Instant STRICT_USAGE_DATE = Instant.parse("2019-07-01T00:00:00Z");

    /**
     * @param bits kSecKeyUsage*, 0 for a certificate that does not restrict the usage
     */
    private static boolean hasUsage(X509Certificate certificate, int bits) {
        boolean[] usage = certificate.getKeyUsage();
        if (bits == 0 || usage == null) {
            return bits == 0 && usage == null;
        }
        return IntStream.range(0, Integer.SIZE).filter(bit -> (bits & 1 << bit) != 0).allMatch(bit -> usage[bit]);
    }

    /**
     * @param maximums the longest time that a certificate may be valid, in seconds, each with the date from which on it counts
     */
    private static boolean isShortEnough(X509Certificate certificate, List<?> maximums) {
        Instant start = certificate.getNotBefore().toInstant();
        long seconds = start.until(certificate.getNotAfter().toInstant(), ChronoUnit.SECONDS);
        return maximums.stream().map(maximum -> (List<?>) maximum).allMatch(maximum -> start.isBefore((Instant) maximum.get(0)) || seconds <= (Double) maximum.get(1));
    }

    /**
     * @param end of the certificates to look at
     */
    private void failIf(String name, int begin, int end, Predicate<X509Certificate> failure) {
        for (int i = begin; i < end; i++) {
            if (failure.test(chain.get(i))) {
                fail(name, i);
            }
        }
    }

    private boolean isTrustedBySystem() {
        return trusted && !anchorsOnly && getSystemAnchors().contains(chain.get(chain.size() - 1));
    }

    private static boolean isHashedWith(X509Certificate certificate, Collection<String> hashes) {
        return hashes.stream().anyMatch(certificate.getSigAlgName()::startsWith);
    }

    /**
     * @return whether its key has as many bits as one of its kind needs: there are RSA and elliptic curves
     */
    private static boolean hasKeyOf(X509Certificate certificate, int rsa, int curve) {
        PublicKey key = certificate.getPublicKey();
        if (key instanceof RSAKey) {
            return ((RSAKey) key).getModulus().bitLength() >= rsa;
        }
        return key instanceof ECKey && ((ECKey) key).getParams().getOrder().bitLength() >= curve;
    }

    private static boolean hasWeakKey(X509Certificate certificate) {
        return !hasKeyOf(certificate, 1024, 160);
    }

    private void checkValidity(String name, int from, int to) {
        for (int i = from; i <= to; i++) {
            if (date.before(chain.get(i).getNotBefore()) || date.after(chain.get(i).getNotAfter())) {
                fail(name, i);
            }
        }
    }

    /**
     * Goes down from the top, since a certificate tells how many authorities there may be below it.
     */
    private void checkConstraints(String name) {
        int left = Integer.MAX_VALUE;
        for (int i = getIssuerCount() - 1; i > 0; i--) {
            int length = chain.get(i).getBasicConstraints(); // -1 for one that is none of an authority
            if (length == -1 || left == 0) {
                fail(name, i);
            }
            left = Math.min(left - 1, length);
        }
    }

    private static byte[] getSubjectKeyId(X509Certificate certificate) {
        byte[] extension = certificate.getExtensionValue(SUBJECT_KEY_ID);
        return extension == null ? null : (byte[]) DerPropertyList.decode((byte[]) DerPropertyList.decode(extension));
    }

    /**
     * It is a sequence, where the id has the context-specific tag 0.
     */
    private static byte[] getAuthorityKeyId(X509Certificate certificate) {
        byte[] extension = certificate.getExtensionValue(AUTHORITY_KEY_ID);
        byte[] sequence = extension == null ? null : (byte[]) DerPropertyList.decode(extension);
        return sequence == null || sequence[2] != (byte) 0x80 ? null : Arrays.copyOfRange(sequence, 4, 4 + sequence[3]);
    }

    /**
     * @param allowed object identifiers, where an empty one stands for a certificate that does not restrict the usage
     */
    private static boolean isUsable(X509Certificate certificate, List<?> allowed) {
        List<String> usages = getUsages(certificate);
        return allowed.stream().map(id -> toText((byte[]) id)).anyMatch(id -> usages.isEmpty() ? id.isEmpty() : usages.contains(id));
    }

    /**
     * @return its extended usages, none for one that does not restrict them
     */
    private static List<String> getUsages(X509Certificate certificate) {
        try {
            List<String> usages = certificate.getExtendedKeyUsage();
            return usages == null ? Collections.emptyList() : usages;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String toText(byte[] id) {
        if (id.length == 0) {
            return "";
        }
        StringBuilder text = new StringBuilder().append(id[0] / 40).append('.').append(id[0] % 40);
        long number = 0;
        for (int i = 1; i < id.length; i++) {
            number = number << 7 | id[i] & 0x7f;
            if (id[i] >= 0) {
                text.append('.').append(number);
                number = 0;
            }
        }
        return text.toString();
    }

}
