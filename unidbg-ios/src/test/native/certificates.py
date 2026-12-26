# Makes the certificates of the tests: certificates.h for security.m and connection.m, and https.p12 for the server of
# ConnectionTest. They are valid until 2100, and need the package cryptography.
import base64
import datetime
import ipaddress
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

HOST = 'www.unidbg.test'


def new_key():
    return rsa.generate_private_key(65537, 2048)


def name(common_name):
    if common_name is None:
        return x509.Name([])
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'unidbg'), x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def names(*values):
    return x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(value[3:])) if value.startswith('ip:') else x509.DNSName(value) for value in values])


def make(subject, key, issuer=None, issuer_key=None, start=2026, end=2100, critical=(), others=()):
    builder = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer or subject)).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(datetime.datetime(start, 1, 1)).not_valid_after(datetime.datetime(end, 1, 1)))
    for extension in critical:
        builder = builder.add_extension(extension, True)
    for extension in others:
        builder = builder.add_extension(extension, False)
    return builder.sign(issuer_key or key, hashes.SHA256())


CA = x509.BasicConstraints(True, None)
SIGNS_DATA_ONLY = x509.KeyUsage(True, False, False, False, False, False, False, False, False)
UNKNOWN = x509.UnrecognizedExtension(ObjectIdentifier('1.2.3.4'), b'\x05\x00')

root_key, middle_key, leaf_key, other_key = new_key(), new_key(), new_key(), new_key()


def leaf(**options):
    return make(HOST, leaf_key, 'unidbg intermediate', middle_key, **{**dict(others=[names(HOST)]), **options})


def below(issuer, key=middle_key, others=()):
    return make(HOST, leaf_key, issuer, key, others=[names(HOST), *others])


certificates = {
    'root': make('unidbg root', root_key, critical=[CA]),
    'middle': make('unidbg intermediate', middle_key, 'unidbg root', root_key, critical=[CA]),
    'leaf': leaf(),
    'self': make(HOST, leaf_key, others=[names(HOST)]),
    'forged': make(HOST, leaf_key, 'unidbg intermediate', leaf_key, others=[names(HOST)]),
    'expired': leaf(start=2020, end=2021),
    'no_names': leaf(others=()),
    'other_name': leaf(others=[names('other.unidbg.test')]),
    'wildcard': leaf(others=[names('*.unidbg.test')]),
    'part': leaf(others=[names('w*.unidbg.test')]),
    'address': leaf(others=[names('ip:127.0.0.1')]),
    'no_subject': make(None, leaf_key, 'unidbg intermediate', middle_key, critical=[names(HOST)]),
    'client': leaf(others=[names(HOST), x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH])]),
    'server': leaf(others=[names(HOST), x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH])]),
    'critical': leaf(critical=[UNKNOWN]),
    'unknown': leaf(others=[names(HOST), UNKNOWN]),
    # Issuers that must not be one, each with a certificate below it
    'no_ca': make('unidbg no ca', middle_key, 'unidbg root', root_key),
    'below_no_ca': below('unidbg no ca'),
    'short': make('unidbg short', middle_key, 'unidbg root', root_key, critical=[x509.BasicConstraints(True, 0)]),
    'below_short': make('unidbg below short', other_key, 'unidbg short', middle_key, critical=[CA]),
    'deep': below('unidbg below short', other_key),
    'old': make('unidbg old', middle_key, 'unidbg root', root_key, start=2020, end=2021, critical=[CA]),
    'below_old': below('unidbg old'),
    'no_sign': make('unidbg no sign', middle_key, 'unidbg root', root_key, critical=[CA, SIGNS_DATA_ONLY]),
    'below_no_sign': below('unidbg no sign'),
    'with_id': make('unidbg id', middle_key, 'unidbg root', root_key, critical=[CA], others=[x509.SubjectKeyIdentifier.from_public_key(middle_key.public_key())]),
    'same_id': below('unidbg id', others=[x509.AuthorityKeyIdentifier.from_issuer_public_key(middle_key.public_key())]),
    'other_id': below('unidbg id', others=[x509.AuthorityKeyIdentifier.from_issuer_public_key(leaf_key.public_key())]),
}
https = make('unidbg server', leaf_key, 'unidbg root', root_key, others=[names('localhost', 'ip:127.0.0.1')])

if __name__ == '__main__':
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    with open('certificates.h', 'w') as header:
        header.write('// Made by certificates.py\n\nstatic const struct { const char *name, *base64; } certificates[] = {\n')
        for key, certificate in certificates.items():
            header.write('  {"%s", "%s"},\n' % (key, base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode()))
        header.write('};\n')
    # Java 8 reads this kind of encryption
    encryption = (serialization.PrivateFormat.PKCS12.encryption_builder().key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
                  .hmac_hash(hashes.SHA1()).build(b'unidbg'))
    with open('../resources/https.p12', 'wb') as store:
        store.write(pkcs12.serialize_key_and_certificates(b'https', leaf_key, https, [certificates['root']], encryption))
