"""Certificates built at test time: a CA and a leaf on chosen keys."""

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def ec_key(curve=ec.SECP256R1):
    return ec.generate_private_key(curve())


def certificate(subject_key, issuer_key, subject, issuer, is_ca):
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        # Ten years, so the expiry check never flips a test on a later run.
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), True)
        .sign(issuer_key, hashes.SHA256())
    )


def pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def chain(leaf_key, ca_key):
    """(leaf PEM, CA PEM): leaf 'example.test' signed by 'Test CA'."""
    ca = certificate(ca_key, ca_key, "Test CA", "Test CA", True)
    leaf = certificate(leaf_key, ca_key, "example.test", "Test CA", False)
    return pem(leaf), pem(ca)
