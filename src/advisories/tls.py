"""HTTPS without certificates from elsewhere: an authority of this installation and the
server certificate it signs, kept in ``<data dir>/tls``.

Clients trust the authority (``advisories connection`` prints it), so the server
certificate can be renewed without touching them. The authority's key never leaves
the data directory and is read only when a certificate is made.
"""

from __future__ import annotations

import fcntl
import ipaddress
import json
import os
import re
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_DAYS = 3650
SERVER_DAYS = 825
RENEW_BEFORE_DAYS = 60  # a server certificate with less left is renewed
CA_WARN_DAYS = 365  # the authority cannot be replaced without the clients: warn early
_HOST = re.compile(
    r"(?=.{1,253}\Z)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\Z"
)


class TlsError(ValueError):
    """A name or a file of the certificates is not usable."""


@dataclass(frozen=True)
class Files:
    folder: Path

    @property
    def ca(self) -> Path:
        return self.folder / "ca.crt"

    @property
    def ca_key(self) -> Path:
        return self.folder / "ca.key"

    @property
    def cert(self) -> Path:
        return self.folder / "tls.crt"

    @property
    def key(self) -> Path:
        return self.folder / "tls.key"

    @property
    def names(self) -> Path:
        return self.folder / "tls.names"


def check_name(name: str) -> str:
    """An address or a DNS name a client may use; TlsError otherwise."""
    try:
        return str(ipaddress.ip_address(name))
    except ValueError:
        pass
    if not _HOST.match(name):
        raise TlsError(f"{name!r} is neither an IP address nor a host name")
    return name.lower()


def names_for(given: tuple[str, ...] | list[str]) -> list[str]:
    """The names in the certificate: those given, then the loopback names. The host
    name of a container is left out: it changes when the container is made again."""
    found: list[str] = []
    for name in [*(check_name(name) for name in given), "localhost", "127.0.0.1", "::1"]:
        if name not in found:
            found.append(name)
    return found


def _general_names(names: list[str]) -> list[x509.GeneralName]:
    out: list[x509.GeneralName] = []
    for name in names:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            out.append(x509.DNSName(name))
    return out


def _write(path: Path, data: bytes) -> None:
    """Write next to the target and move into place, so a reader never sees half a file.
    Only the service's user may read any of them, certificates included."""
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _usage(**allowed: bool) -> x509.KeyUsage:
    flags = {
        name: allowed.get(name, False)
        for name in (
            "digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
            "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only",
        )
    }  # fmt: skip
    return x509.KeyUsage(**flags)


def _key_bytes(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _now() -> datetime:
    return datetime.now(UTC)


def make_authority(files: Files, now: datetime | None = None, days: int = CA_DAYS) -> None:
    now = now or _now()
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"advisories authority {secrets.token_hex(4)}")]
    )
    public = key.public_key()
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .sign(key, hashes.SHA256())
    )
    files.folder.mkdir(parents=True, exist_ok=True)
    _write(files.ca_key, _key_bytes(key))
    _write(files.ca, certificate.public_bytes(serialization.Encoding.PEM))


def issue(
    files: Files, names: list[str], now: datetime | None = None, days: int = SERVER_DAYS
) -> None:
    """A new key and a certificate for ``names``, signed by the authority."""
    now = now or _now()
    authority = x509.load_pem_x509_certificate(files.ca.read_bytes())
    authority_key = serialization.load_pem_private_key(files.ca_key.read_bytes(), password=None)
    if not isinstance(authority_key, ec.EllipticCurvePrivateKey):
        raise TlsError(f"{files.ca_key} is not the key of this service's authority")
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key()
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0][:64])]))
        .issuer_name(authority.subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(min(now + timedelta(days=days), authority.not_valid_after_utc))
        .add_extension(x509.SubjectAlternativeName(_general_names(names)), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(digital_signature=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(authority_key.public_key()),
            critical=False,
        )
        .sign(authority_key, hashes.SHA256())
    )
    _write(files.key, _key_bytes(key))
    _write(files.cert, certificate.public_bytes(serialization.Encoding.PEM))
    _write(files.names, json.dumps(names).encode())


def _days_left(path: Path, now: datetime) -> int:
    certificate = x509.load_pem_x509_certificate(path.read_bytes())
    return (certificate.not_valid_after_utc - now).days


def _signed_by_authority(files: Files) -> bool:
    try:
        authority = x509.load_pem_x509_certificate(files.ca.read_bytes())
        certificate = x509.load_pem_x509_certificate(files.cert.read_bytes())
        certificate.verify_directly_issued_by(authority)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


@contextmanager
def _locked(files: Files) -> Iterator[None]:
    """The server and `advisories connection` may both start at once: one makes the files."""
    files.folder.mkdir(parents=True, exist_ok=True)
    handle = os.open(files.folder / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
    finally:
        os.close(handle)


def ensure(files: Files, names: list[str], now: datetime | None = None) -> list[str]:
    """Make what is missing and renew what is due. Returns what changed: ``authority``
    (clients need the new one) and/or ``certificate``."""
    now = now or _now()
    changed: list[str] = []
    with _locked(files):
        if not (files.ca.exists() and files.ca_key.exists()):
            make_authority(files, now)
            changed.append("authority")
        try:
            same_names = json.loads(files.names.read_text("utf-8")) == names
        except (OSError, ValueError):
            same_names = False
        due = (
            not (files.cert.exists() and files.key.exists())
            or not same_names
            or _days_left(files.cert, now) < RENEW_BEFORE_DAYS
            or not _signed_by_authority(files)
        )
        if changed or due:
            issue(files, names, now)
            changed.append("certificate")
    return changed


def describe(files: Files, now: datetime | None = None) -> dict[str, Any]:
    """What is in use and how long it lasts, for the status and `advisories connection`."""
    now = now or _now()
    if not files.cert.exists() or not files.ca.exists():
        return {"names": [], "certificate_days_left": None, "authority_days_left": None}
    try:
        names = json.loads(files.names.read_text("utf-8"))
    except (OSError, ValueError):
        names = []
    found: dict[str, Any] = {
        "names": names,
        "certificate_days_left": _days_left(files.cert, now),
        "authority_days_left": _days_left(files.ca, now),
    }
    if found["authority_days_left"] < CA_WARN_DAYS:
        found["warning"] = (
            "the authority ends within a year: delete ca.crt and ca.key in the tls directory "
            "of the data directory, restart, and give clients the new authority"
        )
    return found


def url(host: str, port: int) -> str:
    try:
        shown = f"[{host}]" if ipaddress.ip_address(host).version == 6 else host
    except ValueError:
        shown = host
    return f"https://{shown}:{port}"
