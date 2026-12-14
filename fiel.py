"""Carga de la e.firma (FIEL) del SAT y firmado RSA-SHA1."""
import base64
import os
import subprocess
from datetime import timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

OID_UNIQUE_ID = ObjectIdentifier("2.5.4.45")  # x500UniqueIdentifier: "RFC / CURP"


class FielError(Exception):
    """Error al leer o validar la e.firma."""


def _load_key(key_der: bytes, password: str):
    try:
        key = serialization.load_der_private_key(key_der, password=password.encode("utf-8"))
    except Exception:
        key = None
        # Respaldo: llaves antiguas del SAT (PBES1) que cryptography no abre.
        env = dict(os.environ, FIEL_PWD=password)
        for extra in ([], ["-legacy"]):
            try:
                r = subprocess.run(
                    ["openssl", "pkcs8", "-inform", "DER", "-passin", "env:FIEL_PWD", *extra],
                    input=key_der, capture_output=True, env=env, timeout=20,
                )
            except (FileNotFoundError, subprocess.TimeoutExpired):
                break
            if r.returncode == 0 and b"PRIVATE KEY" in r.stdout:
                key = serialization.load_pem_private_key(r.stdout, password=None)
                break
        if key is None:
            raise FielError("No se pudo abrir la llave (.key): contraseña incorrecta o archivo dañado.")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise FielError("La llave (.key) no es una llave RSA.")
    return key


class Fiel:
    def __init__(self, cer_der: bytes, key_der: bytes, password: str):
        try:
            self.cert = x509.load_der_x509_certificate(cer_der)
        except Exception:
            raise FielError("El archivo .cer no es válido (debe ser el certificado en formato DER del SAT).")
        self.key = _load_key(key_der, password)
        pub_cert = self.cert.public_key().public_numbers()
        pub_key = self.key.public_key().public_numbers()
        if pub_cert != pub_key:
            raise FielError("El .key no corresponde al .cer (no son del mismo par de e.firma).")

    # --- datos del certificado ---
    @property
    def rfc(self) -> str:
        for attr in self.cert.subject.get_attributes_for_oid(OID_UNIQUE_ID):
            return str(attr.value).split("/")[0].strip().upper()
        return ""

    @property
    def nombre(self) -> str:
        for attr in self.cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            return str(attr.value)
        return ""

    @property
    def vigencia_hasta(self):
        return self.cert.not_valid_after_utc if hasattr(self.cert, "not_valid_after_utc") \
            else self.cert.not_valid_after.replace(tzinfo=timezone.utc)

    @property
    def vigencia_desde(self):
        return self.cert.not_valid_before_utc if hasattr(self.cert, "not_valid_before_utc") \
            else self.cert.not_valid_before.replace(tzinfo=timezone.utc)

    @property
    def cert_b64(self) -> str:
        return base64.b64encode(self.cert.public_bytes(serialization.Encoding.DER)).decode()

    @property
    def issuer_name(self) -> str:
        return self.cert.issuer.rfc4514_string()

    @property
    def serial(self) -> str:
        return str(self.cert.serial_number)

    def sign_sha1(self, data: bytes) -> bytes:
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA1())
