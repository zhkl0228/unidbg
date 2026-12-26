package com.github.unidbg.ios.security;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * The hosts that a certificate is for.
 */
final class HostnameMatcher {

    /**
     * The kinds of names in a certificate.
     */
    private static final int DNS_NAME = 2;
    private static final int IP_ADDRESS = 7;

    private final List<String> names = new ArrayList<>();
    private final List<String> addresses = new ArrayList<>();

    HostnameMatcher(X509Certificate certificate) {
        try {
            Collection<List<?>> alternatives = certificate.getSubjectAlternativeNames();
            for (List<?> alternative : alternatives == null ? Collections.<List<?>>emptyList() : alternatives) {
                int kind = (Integer) alternative.get(0);
                if (kind == DNS_NAME) {
                    names.add((String) alternative.get(1));
                } else if (kind == IP_ADDRESS) {
                    addresses.add((String) alternative.get(1));
                }
            }
            if (names.isEmpty()) { // only then the name of the subject counts
                for (Rdn part : new LdapName(certificate.getSubjectX500Principal().getName()).getRdns()) {
                    if ("CN".equals(part.getType())) {
                        names.add((String) part.getValue());
                    }
                }
            }
        } catch (CertificateParsingException | InvalidNameException e) {
            throw new IllegalStateException(e);
        }
    }

    boolean matches(String host) {
        String name = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        return addresses.contains(host) || names.stream().anyMatch(pattern -> matches(pattern, name));
    }

    /**
     * The first label of a pattern may have a * for the rest of it.
     */
    private static boolean matches(String pattern, String host) {
        int star = pattern.indexOf('*');
        if (star == -1) {
            return pattern.equalsIgnoreCase(host);
        }
        int end = host.indexOf('.');
        String prefix = pattern.substring(0, star);
        return end > star && prefix.equalsIgnoreCase(host.substring(0, star)) && pattern.substring(star + 1).equalsIgnoreCase(host.substring(end));
    }

}
