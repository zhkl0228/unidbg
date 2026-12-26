# Makes security_vectors.h for newer_security.m: what each algorithm of a SecKey gives, made without Apple's code. It needs the
# package cryptography.
import base64
import datetime
import hashlib
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

MESSAGE = b'a message'
HASHES = {'SHA1': hashes.SHA1(), 'SHA224': hashes.SHA224(), 'SHA256': hashes.SHA256(), 'SHA384': hashes.SHA384(), 'SHA512': hashes.SHA512()}
SHARED_SIZE = 100
SHARED_INFO = b'info'

rsa_keys = {'rsa%d' % size: rsa.generate_private_key(65537, size) for size in (2048, 4096)}
ec_keys = {'ec%d' % curve.key_size: ec.generate_private_key(curve) for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1())}
ORDERS = {
    256: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
    384: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
    521: 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
}


def digest(name, data):
    return hashlib.new(name.lower(), data).digest()


def point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def export(key):
    if isinstance(key, rsa.RSAPrivateKey):
        return (key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()),
                key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1))
    return point(key) + key.private_numbers().private_value.to_bytes((key.key_size + 7) // 8, 'big'), point(key)


def derive(name, secret, info, size):
    result = b''
    counter = 1
    while len(result) < size:
        result += digest(name, secret + counter.to_bytes(4, 'big') + info)
        counter += 1
    return result[:size]


def rsa_signatures(key):
    numbers, size = key.private_numbers(), key.key_size // 8
    yield 'raw', pow(int.from_bytes(MESSAGE, 'big'), numbers.d, numbers.public_numbers.n).to_bytes(size, 'big')
    block = b'\x00\x01' + b'\xff' * (size - 3 - len(MESSAGE)) + b'\x00' + MESSAGE
    yield 'digest-PKCS1v15', pow(int.from_bytes(block, 'big'), numbers.d, numbers.public_numbers.n).to_bytes(size, 'big')
    for name, algorithm in HASHES.items():
        for kind in 'digest', 'message':
            yield '%s-PKCS1v15:%s' % (kind, name), key.sign(MESSAGE, padding.PKCS1v15(), algorithm)
            size_in_name = 24 if name == 'SHA224' else algorithm.digest_size  # a mistake of Apple's, the salt has 28 bytes
            yield '%s-PSS:%s:%s:%d' % (kind, name, name, size_in_name), key.sign(MESSAGE, padding.PSS(padding.MGF1(algorithm), algorithm.digest_size), algorithm)


def ecdsa(key, data):
    """The numbers of a signature of a digest, of which the first bits count as far as there are such of the order"""
    order, number = ORDERS[key.key_size], int.from_bytes(data, 'big') >> max(8 * len(data) - key.key_size, 0)
    once = ec.generate_private_key(key.curve).private_numbers()
    r = once.public_numbers.x % order
    return r, pow(once.private_value, -1, order) * (number + r * key.private_numbers().private_value) % order


def ec_signatures(key):
    size = (key.key_size + 7) // 8

    def plain(numbers):
        return b''.join(number.to_bytes(size, 'big') for number in numbers)

    yield 'RFC4754', plain(ecdsa(key, MESSAGE))
    yield 'digest-X962', utils.encode_dss_signature(*ecdsa(key, MESSAGE))
    yield 'digest-RFC4754', plain(ecdsa(key, MESSAGE))
    for name in HASHES:
        for kind in 'digest', 'message':
            yield '%s-X962:%s' % (kind, name), utils.encode_dss_signature(*ecdsa(key, digest(name, MESSAGE)))
            yield '%s-RFC4754:%s' % (kind, name), plain(ecdsa(key, digest(name, MESSAGE)))


def rsa_ciphertexts(key):
    public, size = key.public_key(), key.key_size // 8
    numbers = public.public_numbers()
    yield 'raw', pow(int.from_bytes(MESSAGE, 'big'), numbers.e, numbers.n).to_bytes(size, 'big')
    yield 'PKCS1', public.encrypt(MESSAGE, padding.PKCS1v15())
    for name, algorithm in HASHES.items():
        oaep = padding.OAEP(padding.MGF1(algorithm), algorithm, None)
        yield 'OAEP:%s' % name, public.encrypt(MESSAGE, oaep)
        session = os.urandom(32 if size >= 512 else 16)
        yield 'OAEP:%s:AESGCM' % name, public.encrypt(session, oaep) + AESGCM(session).encrypt(bytes(16), MESSAGE, export(key)[1])


def ec_ciphertexts(key):
    size = 32 if key.key_size > 256 else 16
    for name in HASHES:
        once = ec.generate_private_key(key.curve)
        secret = once.exchange(ec.ECDH(), key.public_key())
        yield 'ECDH:KDFX963:%s:AESGCM' % name, point(once) + AESGCM(derive(name, secret, point(once), size)).encrypt(bytes(16), MESSAGE, None)
        if name != 'SHA1':
            derived = derive(name, secret, point(once), size + 16)
            yield 'ECDHC:KDFX963:%s:AESGCM-KDFIV' % name, point(once) + AESGCM(derived[:size]).encrypt(derived[size:], MESSAGE, None)


def exchanges(key, peer):
    secret = key.exchange(ec.ECDH(), peer.public_key())
    yield 'ECDH', secret
    for name in HASHES:
        yield 'ECDH:KDFX963:%s' % name, derive(name, secret, SHARED_INFO, SHARED_SIZE)


def make_certificate():
    """Of a key of an elliptic curve, for an address of electronic mail"""
    key = ec_keys['ec384']
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, ' Two  Words '), x509.NameAttribute(NameOID.COMMON_NAME, 'first'), x509.NameAttribute(NameOID.COMMON_NAME, 'last')])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(0x8000000001)
               .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2100, 1, 1))
               .add_extension(x509.SubjectAlternativeName([x509.RFC822Name('one@unidbg.test'), x509.RFC822Name('two@unidbg.test')]), False))
    return builder.sign(key, hashes.SHA384()).public_bytes(serialization.Encoding.DER)


def make_chain():
    """A server, an issuer that says that it is none, and a root"""
    key = ec_keys['ec256']

    def certificate(subject, issuer, extension):
        names = [x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]) for name in (subject, issuer)]
        builder = (x509.CertificateBuilder().subject_name(names[0]).issuer_name(names[1]).public_key(key.public_key()).serial_number(1)
                   .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2100, 1, 1)).add_extension(extension, True))
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    return [certificate('server', 'no issuer', x509.SubjectAlternativeName([x509.DNSName('www.unidbg.test')])),
            certificate('no issuer', 'root', x509.BasicConstraints(False, None)), certificate('root', 'root', x509.BasicConstraints(True, None))]


def encode(data):
    return '"%s"' % base64.b64encode(data).decode()


def write_table(header, name, prefix, results):
    header.write('\nstatic const Vector %s[] = {\n' % name)
    for key, algorithm, result in results:
        header.write('  {"%s", "algid:%s:%s", %s},\n' % (key, prefix, algorithm, encode(result)))
    header.write('};\n')


if __name__ == '__main__':
    keys = {**rsa_keys, **ec_keys}
    peers = {name: ec.generate_private_key(key.curve) for name, key in ec_keys.items()}
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    with open('security_vectors.h', 'w') as header:
        header.write('// Made by security_vectors.py\n\n#define MESSAGE "%s"\n#define SHARED_SIZE %d\n#define SHARED_INFO "%s"\n' % (MESSAGE.decode(), SHARED_SIZE, SHARED_INFO.decode()))
        header.write('#define CERTIFICATE %s\n\ntypedef struct { const char *key, *algorithm, *result; } Vector;\n' % encode(make_certificate()))
        header.write('\nstatic const char *no_issuer[] = {%s};\n' % ', '.join(map(encode, make_chain())))
        header.write('\nstatic const struct { const char *name, *private, *public, *peer; } keys[] = {\n')
        for name, key in keys.items():
            private, public = export(key)
            header.write('  {"%s", %s, %s, %s},\n' % (name, encode(private), encode(public), encode(point(peers[name])) if name in peers else 'NULL'))
        header.write('};\n')
        write_table(header, 'signatures', 'sign', [(name, 'RSA:' + algorithm, result) for name, key in rsa_keys.items() if name == 'rsa2048' for algorithm, result in rsa_signatures(key)]
                    + [(name, 'ECDSA:' + algorithm, result) for name, key in ec_keys.items() for algorithm, result in ec_signatures(key)])
        write_table(header, 'ciphertexts', 'encrypt', [(name, 'RSA:' + algorithm, result) for name, key in rsa_keys.items() for algorithm, result in rsa_ciphertexts(key) if name == 'rsa2048' or 'SHA256' in algorithm]
                    + [(name, 'ECIES:' + algorithm, result) for name, key in ec_keys.items() for algorithm, result in ec_ciphertexts(key)])
        write_table(header, 'exchanges', 'keyexchange', [(name, algorithm, result) for name, key in ec_keys.items() for algorithm, result in exchanges(key, peers[name])])
