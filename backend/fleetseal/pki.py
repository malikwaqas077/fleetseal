"""Certificates. The authority signs requests; a device's private key never leaves the device."""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import DNSName, PolicyBuilder, Store, VerificationError

DOMAIN = "fleet.example"
SERVER = f"updates.{DOMAIN}"


class Rejected(Exception):
    """The certificate or signature is not acceptable. The text says why."""


def at(day: date, hour: int = 12) -> datetime:
    return datetime.combine(day, time(hour), UTC)


def new_key() -> str:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _key(pem: str) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(pem.encode(), None)


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def load(pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode())


def serial(pem: str) -> str:
    return f"{load(pem).serial_number:x}"


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _usage(sign_certs: bool) -> x509.KeyUsage:
    return x509.KeyUsage(digital_signature=not sign_certs, key_cert_sign=sign_certs, crl_sign=sign_certs, content_commitment=False,
                         key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False)


def authority(name: str, day: date, years: int, parent: tuple[str, str] | None = None) -> tuple[str, str]:
    """Create a certificate authority: self-signed if it has no parent, otherwise signed by the parent (certificate, key)."""
    key_pem = new_key()
    key = _key(key_pem)
    issuer_cert, issuer_key = (load(parent[0]), _key(parent[1])) if parent else (None, key)
    issuer_pub = issuer_cert.public_key() if issuer_cert else key.public_key()
    cert = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(issuer_cert.subject if issuer_cert else _name(name))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(at(day, 0)).not_valid_after(at(day + timedelta(days=365 * years), 0))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0 if parent else 1), critical=True)
            .add_extension(_usage(sign_certs=True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub), critical=False)
            .sign(issuer_key, hashes.SHA256()))
    return _pem(cert), key_pem


def request(key_pem: str, name: str) -> str:
    csr = x509.CertificateSigningRequestBuilder().subject_name(_name(name)).sign(_key(key_pem), hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def issue(csr_pem: str, name: str, day: date, days: int, ca: tuple[str, str], server: bool = False) -> str:
    """Sign a request. The name comes from the back office's own records, never from the request."""
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    if not csr.is_signature_valid:
        raise Rejected("The request is not signed by its own key.")
    if not isinstance(csr.public_key(), ec.EllipticCurvePublicKey) or not isinstance(csr.public_key().curve, ec.SECP256R1):
        raise Rejected("Only P-256 keys are accepted.")
    ca_cert = load(ca[0])
    dns = name if server else f"{name.lower()}.{DOMAIN}"
    usage = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
    return _pem(x509.CertificateBuilder().subject_name(_name(name)).issuer_name(ca_cert.subject).public_key(csr.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(at(day, 0)).not_valid_after(at(day + timedelta(days=days), 0))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(_usage(sign_certs=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
                .sign(_key(ca[1]), hashes.SHA256()))


def sign(key_pem: str, data: bytes) -> bytes:
    return _key(key_pem).sign(data, ec.ECDSA(hashes.SHA256()))


def verify(cert_pem: str, issuing_pem: str, root_pem: str, day: date, server: bool = False) -> str:
    """Check the whole chain on the given day and return the certificate's name."""
    cert = load(cert_pem)
    if at(day) >= cert.not_valid_after_utc:
        raise Rejected(f"The certificate expired on {cert.not_valid_after_utc.date()}.")
    policy = PolicyBuilder().store(Store([load(root_pem)])).time(at(day))
    try:
        if server:
            policy.build_server_verifier(DNSName(SERVER)).verify(cert, [load(issuing_pem)])
        else:
            policy.build_client_verifier().verify(cert, [load(issuing_pem)])
    except VerificationError as e:
        raise Rejected("The certificate does not lead back to our root.") from e
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def check_signature(cert_pem: str, data: bytes, signature: bytes) -> None:
    try:
        load(cert_pem).public_key().verify(signature, data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as e:
        raise Rejected("The sender does not hold the certificate's private key.") from e


def expiry(pem: str) -> date:
    return load(pem).not_valid_after_utc.date()


def start(pem: str) -> date:
    return load(pem).not_valid_before_utc.date()


def crl(revoked: list[tuple[str, date]], day: date, ca: tuple[str, str]) -> str:
    b = x509.CertificateRevocationListBuilder().issuer_name(load(ca[0]).subject).last_update(at(day, 0)).next_update(at(day + timedelta(days=7), 0))
    for number, when in revoked:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(int(number, 16)).revocation_date(at(when, 0)).build())
    return b.sign(_key(ca[1]), hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()
