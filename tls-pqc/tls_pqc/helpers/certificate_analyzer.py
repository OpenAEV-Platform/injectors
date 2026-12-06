"""Read the certificate chain a server sends and rate each certificate's keys.

Every certificate is described by its subject, issuer, CA flag, expiry, signature
algorithm, public key algorithm and size.

A certificate is weak today (a Weakness finding) when it is expired, signed with
SHA-1 or MD5, or carries a key below what classical attacks allow (RSA or DSA
under 2048 bits, an elliptic curve under 256 bits).

Two flags matter for the post-quantum transition, and are migration notes only
(the certificate is sound today and its signature cannot be forged after the
fact):

- a CA certificate on an ECDSA P-256 key: Chrome stops trusting P-256 CA keys
  from 15 March 2027;
- a classical key below the sizes the NSA asks for during the transition
  (RSA 3072 bits, EC P-384), the interim floor until ML-DSA certificates.
"""

import datetime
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
# Below these sizes a key is weak today, not only for the post-quantum transition.
RSA_WEAK_BITS = 2048
EC_WEAK_BITS = 256
# Signature hashes broken for certificate signatures.
WEAK_SIGNATURE_HASHES = ("sha1", "md5", "md2")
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
    expired: bool = False
    weak_signature: bool = False
    weak_key: bool = False

    def label(self) -> str:
        return self.subject or f"certificate {self.position}"

    def weaknesses(self) -> List[str]:
        """Why the certificate is weak today, worded for the finding line; empty
        when it is sound against classical attacks."""
        reasons = []
        if self.expired:
            reasons.append(f"expired on {self.not_after}")
        if self.weak_signature:
            reasons.append(f"signed with {self.signature_algorithm}")
        if self.weak_key:
            reasons.append(
                f"key {self.public_key_algorithm} {self.public_key_size} bits is "
                "too small"
            )
        return reasons

    def to_dict(self) -> dict:
        return asdict(self)


def split_pem_chain(text: str) -> List[str]:
    """The PEM certificates in ``openssl s_client -showcerts`` output, in order."""
    return PEM_BLOCK.findall(text or "")


def analyze_chain(
    pem_blocks: List[str], now: Optional[datetime.datetime] = None
) -> List[CertificateInfo]:
    """One CertificateInfo per certificate that parses; the leaf is position 0."""
    infos = []
    for position, block in enumerate(pem_blocks):
        try:
            cert = x509.load_pem_x509_certificate(block.encode("ascii"))
        except ValueError:
            continue
        infos.append(analyze_certificate(cert, position, now))
    return infos


def analyze_certificate(
    cert: x509.Certificate,
    position: int,
    now: Optional[datetime.datetime] = None,
) -> CertificateInfo:
    algorithm, size, curve, post_quantum = _public_key(cert)
    is_ca = _is_ca(cert, position)
    ca_on_p256 = is_ca and algorithm == "EC" and curve == P256_CURVE
    below = _below_transition_size(algorithm, size)
    signature_algorithm = _signature_algorithm(cert)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return CertificateInfo(
        position=position,
        subject=_name(cert.subject),
        issuer=_name(cert.issuer),
        is_ca=is_ca,
        not_after=_not_after(cert),
        signature_algorithm=signature_algorithm,
        public_key_algorithm=algorithm,
        public_key_size=size,
        curve=curve,
        post_quantum=post_quantum,
        ca_on_p256=ca_on_p256,
        below_transition_size=below,
        expired=_not_after_utc(cert) < now,
        weak_signature=_weak_signature(signature_algorithm),
        weak_key=_weak_key(algorithm, size),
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


def _weak_key(algorithm: str, size: Optional[int]) -> bool:
    if size is None:
        return False
    if algorithm in ("RSA", "DSA"):
        return size < RSA_WEAK_BITS
    if algorithm == "EC":
        return size < EC_WEAK_BITS
    return False


def _weak_signature(signature_algorithm: str) -> bool:
    name = (signature_algorithm or "").lower().replace("-", "")
    return any(name.startswith(h) or f"with{h}" in name for h in WEAK_SIGNATURE_HASHES)


def _name(name: x509.Name) -> str:
    common_names = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if common_names:
        return str(common_names[0].value)
    return name.rfc4514_string()


def _not_after_utc(cert: x509.Certificate) -> datetime.datetime:
    value = getattr(cert, "not_valid_after_utc", None)
    if value is None:
        value = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return value


def _not_after(cert: x509.Certificate) -> str:
    return _not_after_utc(cert).strftime("%Y-%m-%dT%H:%M:%SZ")
