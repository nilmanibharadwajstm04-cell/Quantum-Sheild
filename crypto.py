import hashlib
import os
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_768


def _parse_key_hex(key_hex: str) -> bytes:
    try:
        key = bytes.fromhex(key_hex.strip())
    except ValueError as exc:
        raise ValueError("key_hex must be valid hexadecimal") from exc
    if len(key) != 32:
        raise ValueError("key_hex must be exactly 32 bytes (64 hex chars) for AES-256-GCM")
    return key


def aes_gcm_encrypt(plaintext: str, key_hex: str) -> dict:
    key = _parse_key_hex(key_hex)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return {"nonce_hex": nonce.hex(), "ciphertext_hex": ct.hex()}


def aes_gcm_decrypt(nonce_hex: str, ciphertext_hex: str, key_hex: str) -> str:
    key = _parse_key_hex(key_hex)
    try:
        nonce = bytes.fromhex(nonce_hex.strip())
        ct = bytes.fromhex(ciphertext_hex.strip())
    except ValueError as exc:
        raise ValueError("nonce_hex and ciphertext_hex must be valid hex") from exc
    try:
        pt = AESGCM(key).decrypt(nonce, ct, None)
    except InvalidTag as exc:
        raise ValueError("Decryption failed: invalid authentication tag or wrong key") from exc
    return pt.decode("utf-8")


def _hkdf_aes256(shared_secret: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"quantum-shield").derive(
        shared_secret
    )


def compare_pqc_vs_classical(plaintext: str, iterations: int = 1) -> dict:
    data = plaintext.encode("utf-8")
    results = []

    # 1. RSA-2048 + OAEP + AES-256-GCM (vulnerable to HNDL)
    t0 = time.perf_counter()
    rsa_pub_len = 0
    rsa_wrap_len = 0
    rsa_ok = True
    for _ in range(iterations):
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rsa_pub = rsa_priv.public_key()
        rsa_pub_len = len(
            rsa_pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        session_key = os.urandom(32)
        wrapped = rsa_pub.encrypt(
            session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        rsa_wrap_len = len(wrapped)
        unwrapped = rsa_priv.decrypt(
            wrapped,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        nonce = os.urandom(12)
        ct = AESGCM(session_key).encrypt(nonce, data, None)
        recovered = AESGCM(unwrapped).decrypt(nonce, ct, None).decode("utf-8")
        rsa_ok = rsa_ok and (recovered == plaintext)
    rsa_total = round((time.perf_counter() - t0) * 1000, 2)
    results.append(
        {
            "scheme": "RSA-2048 (OAEP-SHA256) + AES-256-GCM",
            "category": "Classical (Legacy)",
            "quantum_safe": False,
            "hndl_risk": "CRITICAL",
            "broken_by": "Shor's Algorithm (integer factorization)",
            "public_key_bytes": rsa_pub_len,
            "exchange_payload_bytes": rsa_wrap_len,
            "latency_ms": round(rsa_total / iterations, 2),
            "total_ms": rsa_total,
            "verified": rsa_ok,
        }
    )

    # 2. ECDH P-256 + HKDF + AES-256-GCM (vulnerable to HNDL)
    t0 = time.perf_counter()
    ec_pub_len = 0
    ec_ok = True
    for _ in range(iterations):
        alice_ec = ec.generate_private_key(ec.SECP256R1())
        bob_ec = ec.generate_private_key(ec.SECP256R1())
        ec_pub_len = len(
            bob_ec.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
        )
        alice_shared = _hkdf_aes256(alice_ec.exchange(ec.ECDH(), bob_ec.public_key()))
        bob_shared = _hkdf_aes256(bob_ec.exchange(ec.ECDH(), alice_ec.public_key()))
        nonce = os.urandom(12)
        ct = AESGCM(alice_shared).encrypt(nonce, data, None)
        recovered = AESGCM(bob_shared).decrypt(nonce, ct, None).decode("utf-8")
        ec_ok = ec_ok and (recovered == plaintext)
    ec_total = round((time.perf_counter() - t0) * 1000, 2)
    results.append(
        {
            "scheme": "ECDH (secp256r1) + AES-256-GCM",
            "category": "Classical (Legacy)",
            "quantum_safe": False,
            "hndl_risk": "CRITICAL",
            "broken_by": "Shor's Algorithm (elliptic-curve discrete log)",
            "public_key_bytes": ec_pub_len,
            "exchange_payload_bytes": ec_pub_len,
            "latency_ms": round(ec_total / iterations, 2),
            "total_ms": ec_total,
            "verified": ec_ok,
        }
    )

    # 3. ML-KEM-768 (NIST FIPS 203) + HKDF + AES-256-GCM (quantum-safe)
    t0 = time.perf_counter()
    ek_len = 0
    ct_len = 0
    pqc_ok = True
    fingerprint = ""
    for _ in range(iterations):
        ek, dk = ML_KEM_768.keygen()
        kem_secret_a, kem_ct = ML_KEM_768.encaps(ek)
        kem_secret_b = ML_KEM_768.decaps(dk, kem_ct)
        ek_len = len(ek)
        ct_len = len(kem_ct)
        aes_a = _hkdf_aes256(kem_secret_a)
        aes_b = _hkdf_aes256(kem_secret_b)
        nonce = os.urandom(12)
        ct = AESGCM(aes_a).encrypt(nonce, data, None)
        recovered = AESGCM(aes_b).decrypt(nonce, ct, None).decode("utf-8")
        pqc_ok = pqc_ok and (recovered == plaintext)
        fingerprint = hashlib.sha256(aes_a).hexdigest()[:16]
    pqc_total = round((time.perf_counter() - t0) * 1000, 2)
    results.append(
        {
            "scheme": "ML-KEM-768 (NIST FIPS 203) + AES-256-GCM",
            "category": "Post-Quantum (NIST Standard)",
            "quantum_safe": True,
            "hndl_risk": "MITIGATED",
            "broken_by": "Resistant to Shor & Grover (MLWE lattice hardness)",
            "public_key_bytes": ek_len,
            "exchange_payload_bytes": ct_len,
            "latency_ms": round(pqc_total / iterations, 2),
            "total_ms": pqc_total,
            "verified": pqc_ok,
            "derived_key_fingerprint": fingerprint,
        }
    )

    return {"plaintext_bytes": len(data), "iterations": iterations, "comparisons": results}