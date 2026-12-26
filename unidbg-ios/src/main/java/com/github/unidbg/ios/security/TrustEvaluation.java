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
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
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

/**
 * Whether a chain of certificates is trusted: what SecTrustEvaluate asks securityd. The system trusts here what Java does. It
 * does not look for a revocation, and does not tell which certificates have an extended validation.
 */
final class TrustEvaluation {

    private static final Logger log = LoggerFactory.getLogger(TrustEvaluation.class);

    private static final long kSecTrustResultUnspecified = 4; // trusted, without the user having said so
    private static final long kSecTrustResultRecoverableTrustFailure = 5;

    private static final long REFERENCE_DATE = Instant.parse("2001-01-01T00:00:00Z").toEpochMilli();

    private static final String SUBJECT_KEY_ID = "2.5.29.14";
    private static final String AUTHORITY_KEY_ID = "2.5.29.35";

    /**
     * The critical extensions that are understood: the usages of the key, other names, the constraints and the policies.
     */
    private static final Collection<String> KNOWN_EXTENSIONS = Arrays.asList(
            "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.32", "2.5.29.36", "2.5.29.37", "2.5.29.54");

    private static Set<X509Certificate> systemAnchors;

    private final List<X509Certificate> certificates;
    private final Set<X509Certificate> anchors;
    private final List<?> policies;
    private final Date date;

    private final List<X509Certificate> chain = new ArrayList<>();
    private final List<Map<String, Object>> details = new ArrayList<>(); // what is wrong with each of the chain
    private final boolean trusted;

    TrustEvaluation(Map<String, Object> request) {
        this.certificates = parse((List<?>) request.get("certificates"));
        this.anchors = new HashSet<>(parse((List<?>) request.getOrDefault("anchors", Collections.emptyList())));
        if (request.get("anchorsOnly") != Boolean.TRUE) {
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

    Map<String, Object> evaluate() {
        if (!trusted) {
            fail("AnchorTrusted", chain.size() - 1);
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
        reply.put("result", details.stream().allMatch(Map::isEmpty) ? kSecTrustResultUnspecified : kSecTrustResultRecoverableTrustFailure);
        log.debug("evaluate chain={}, details={}", chain, details);
        return reply;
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
            case "BasicContraints": // as it is written there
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
            case "NonEmptySubject":
                requireOfLeaf(name, !leaf.getSubjectX500Principal().getName().isEmpty());
                break;
            case "ExtendedKeyUsage":
                requireOfLeaf(name, isUsable(leaf, (List<?>) value));
                break;
            case "SSLHostname":
                requireOfLeaf(name, new HostnameMatcher(leaf).matches((String) value));
                break;
            case "BlackListedLeaf": // single certificates of the past that Apple has put on a list
            case "GrayListedLeaf":
            case "QualifiedCertStatements":
            case "NoNetworkAccess": // to look for a revocation
                break;
            default:
                throw new UnsupportedOperationException("Unknown option of a policy: " + name + "=" + value);
        }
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
        List<String> usages;
        try {
            usages = certificate.getExtendedKeyUsage();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        return allowed.stream().map(id -> toText((byte[]) id)).anyMatch(id -> usages == null ? id.isEmpty() : usages.contains(id));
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
