import datetime
import hashlib
import hmac
import os

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class ReplayError(Exception):
    pass


class DecryptError(Exception):
    pass


def generate_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def public_der(key):
    public = key.public_key() if hasattr(key, "public_key") else key
    return public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_public(der):
    return serialization.load_der_public_key(der)


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def create_root(common_name="Root CA", days=3650):
    key = generate_key()
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(_name(common_name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def issue_certificate(ca_key, ca_cert, subject, public_key, days=365):
    now = _now()
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )


def cert_der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def load_cert(der):
    return x509.load_der_x509_certificate(der)


def subject_name(cert):
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def check_certificate(cert, root_cert, expected_name=None, now=None):
    now = now or _now()
    if cert.issuer != root_cert.subject:
        return False, "видавець сертифіката не збігається з кореневим"
    try:
        root_cert.public_key().verify(
            cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm
        )
    except InvalidSignature:
        return False, "підпис сертифіката недійсний"
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        return False, "строк дії сертифіката минув або ще не настав"
    if expected_name is not None and subject_name(cert) != expected_name:
        return False, f"ім'я в сертифікаті ({subject_name(cert)}) не збігається з очікуваним ({expected_name})"
    return True, "сертифікат дійсний"


def rsa_encrypt(public_key, data):
    return public_key.encrypt(data, OAEP)


def rsa_decrypt(private_key, data):
    try:
        return private_key.decrypt(data, OAEP)
    except ValueError:
        raise DecryptError("не вдалося розшифрувати секрет premaster")


def derive_keys(premaster, client_random, server_random):
    block = HKDF(
        algorithm=hashes.SHA256(), length=96, salt=client_random + server_random, info=b"tls-sim key expansion"
    ).derive(premaster)
    return {"client_write": block[:32], "server_write": block[32:64], "finished": block[64:]}


def finished_data(key, label, transcript):
    digest = hashlib.sha256(b"".join(transcript)).digest()
    return hmac.new(key, label + digest, hashlib.sha256).digest()


class Channel:
    def __init__(self, send_key, recv_key, send_prefix, recv_prefix):
        self.send_aead = AESGCM(send_key)
        self.recv_aead = AESGCM(recv_key)
        self.send_prefix = send_prefix
        self.recv_prefix = recv_prefix
        self.send_counter = 0
        self.recv_counter = -1

    def seal(self, plaintext, aad):
        counter = self.send_counter
        self.send_counter += 1
        counter_bytes = counter.to_bytes(8, "big")
        return counter_bytes + self.send_aead.encrypt(self.send_prefix + counter_bytes, plaintext, aad)

    def open(self, blob, aad):
        counter = int.from_bytes(blob[:8], "big")
        if counter <= self.recv_counter:
            raise ReplayError("повторне повідомлення відхилено")
        try:
            plaintext = self.recv_aead.decrypt(self.recv_prefix + blob[:8], blob[8:], aad)
        except InvalidTag:
            raise DecryptError("повідомлення змінено або зашифровано іншим ключем")
        self.recv_counter = counter
        return plaintext


def group_seal(key, plaintext, aad):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def group_open(key, blob, aad):
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    except InvalidTag:
        raise DecryptError("групове повідомлення змінено або ключ невірний")
