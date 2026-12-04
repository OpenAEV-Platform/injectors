"""Read the certificate chain a server sends and rate each certificate's keys.

Every certificate is described by its subject, issuer, CA flag, expiry, signature
algorithm, public key algorithm and size. Two flags matter for the post-quantum
transition:

- a CA certificate on an ECDSA P-256 key: Chrome stops trusting P-256 CA keys
  from 15 March 2027;
- a classical key below the sizes the NSA asks for during the transition
  (RSA 3072 bits, EC P-384), the interim floor until ML-DSA certificates.
"""

import re
from dataclasses import asdict, dataclass
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

PEM_BLOCK = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
)

# Post-quantum signature and key OIDs (NIST CSOR, FIPS 204 and 205), named so a
# certificate the library cannot load a key for still reads clearly.
PQC_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{n}": f"SLH-DSA ({n})" for n in range(20, 32)},
}

RSA_MIN_BITS = 3072
EC_MIN_BITS = 384
P256_CURVE = "secp256r1"
CHROME_P256_DISTRUST_DATE = "15 March 2027"


@dataclass
class CertificateInfo:
    position: int
    subject: str
    issuer: str
    is_ca: bool
    not_after: str
    signature_algorithm: str
    public_key_algorithm: str
    public_key_size: Optional[int]
    curve: Optional[str]
    post_quantum: bool
    ca_on_p256: bool
    below_transition_size: bool

    def label(self) -> str:
        return self.subject or f"certificate {self.position}"

    def to_dict(self) -> dict:
        return asdict(self)


def split_pem_chain(text: str) -> List[str]:
    """The PEM certificates in ``openssl s_client -showcerts`` output, in order."""
    return PEM_BLOCK.findall(text or "")


def analyze_chain(pem_blocks: List[str]) -> List[CertificateInfo]:
    """One CertificateInfo per certificate that parses; the leaf is position 0."""
    infos = []
    for position, block in enumerate(pem_blocks):
        try:
            cert = x509.load_pem_x509_certificate(block.encode("ascii"))
        except ValueError:
            continue
        infos.append(analyze_certificate(cert, position))
    return infos


def analyze_certificate(cert: x509.Certificate, position: int) -> CertificateInfo:
    algorithm, size, curve, post_quantum = _public_key(cert)
    is_ca = _is_ca(cert, position)
    ca_on_p256 = is_ca and algorithm == "EC" and curve == P256_CURVE
    below = _below_transition_size(algorithm, size)
    return CertificateInfo(
        position=position,
        subject=_name(cert.subject),
        issuer=_name(cert.issuer),
        is_ca=is_ca,
        not_after=_not_after(cert),
        signature_algorithm=_signature_algorithm(cert),
        public_key_algorithm=algorithm,
        public_key_size=size,
        curve=curve,
        post_quantum=post_quantum,
        ca_on_p256=ca_on_p256,
        below_transition_size=below,
    )


def _public_key(cert: x509.Certificate):
    """(algorithm, size in bits, curve, post-quantum) of the certificate's key."""
    try:
        key = cert.public_key()
    except Exception:  # noqa: BLE001 - an algorithm the library cannot load
        oid = _public_key_oid(cert)
        name = PQC_OIDS.get(oid, oid or "unknown")
        return name, None, None, oid in PQC_OIDS
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None, False
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.curve.key_size, key.curve.name, False
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, None, False
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456, None, False
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None, False
    oid = _public_key_oid(cert)
    name = PQC_OIDS.get(oid, type(key).__name__)
    return name, None, None, oid in PQC_OIDS


def _public_key_oid(cert: x509.Certificate) -> Optional[str]:
    try:
        return cert.public_key_algorithm_oid.dotted_string
    except Exception:  # noqa: BLE001
        return None


def _signature_algorithm(cert: x509.Certificate) -> str:
    oid = cert.signature_algorithm_oid
    if oid.dotted_string in PQC_OIDS:
        return PQC_OIDS[oid.dotted_string]
    name = getattr(oid, "_name", None)
    if name and name != "Unknown OID":
        return name
    return oid.dotted_string


def _is_ca(cert: x509.Certificate, position: int) -> bool:
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        return bool(constraints.value.ca)
    except x509.ExtensionNotFound:
        # A v1 certificate past the leaf position is an issuer.
        return position > 0


def _below_transition_size(algorithm: str, size: Optional[int]) -> bool:
    if size is None:
        return False
    if algorithm in ("RSA", "DSA"):
        return size < RSA_MIN_BITS
    if algorithm == "EC":
        return size < EC_MIN_BITS
    return False


def _name(name: x509.Name) -> str:
    common_names = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if common_names:
        return str(common_names[0].value)
    return name.rfc4514_string()


def _not_after(cert: x509.Certificate) -> str:
    value = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")
