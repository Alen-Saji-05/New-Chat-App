"""
Tamper Demo – MITM Attack Simulation
Shows what happens when an attacker modifies the ciphertext in transit.
HMAC-SHA256 detects the change and the message is dropped.
"""
import os, hmac, hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY      = os.urandom(32)   # AES-256
HMAC_KEY = os.urandom(32)

def aes_enc(key, plaintext):
    iv = os.urandom(16)
    ct = Cipher(algorithms.AES(key), modes.CFB(iv)).encryptor().update(plaintext.encode())
    return iv, ct

def aes_dec(key, iv, ct):
    return Cipher(algorithms.AES(key), modes.CFB(iv)).decryptor().update(ct).decode(errors="replace")

def make_hmac(hkey, data):
    return hmac.new(hkey, data, hashlib.sha256).digest()

def check_hmac(hkey, data, tag):
    return hmac.compare_digest(make_hmac(hkey, data), tag)

# ── Original message ──────────────────────────────────────────
msg = "Transfer 5000 rupees to account 1234"
iv, ct = aes_enc(KEY, msg)
tag    = make_hmac(HMAC_KEY, iv + ct)

print("=" * 54)
print("  MITM Tamper Attack Demo")
print("=" * 54)
print(f"\n[Alice sends]")
print(f"  Plaintext : {msg}")
print(f"  IV        : {iv.hex()}")
print(f"  Ciphertext: {ct.hex()}")
print(f"  HMAC tag  : {tag.hex()[:32]}...")

# ── Attacker intercepts and flips bytes ───────────────────────
tampered_ct = bytes([ct[0] ^ 0xFF, ct[1] ^ 0xAA]) + ct[2:]

print(f"\n[Attacker modifies ciphertext]")
print(f"  Original  : {ct.hex()[:20]}...")
print(f"  Tampered  : {tampered_ct.hex()[:20]}...")

# ── Bob receives tampered packet ──────────────────────────────
print(f"\n[Bob receives]")
if not check_hmac(HMAC_KEY, iv + tampered_ct, tag):
    print("  HMAC VERIFICATION FAILED")
    print("  Message DROPPED – tampering detected!")
else:
    decrypted = aes_dec(KEY, iv, tampered_ct)
    print(f"  Decrypted: {decrypted}")

# ── Comparison: untampered goes through fine ──────────────────
print(f"\n[Normal message (no tampering)]")
if check_hmac(HMAC_KEY, iv + ct, tag):
    print(f"  HMAC OK – message accepted")
    print(f"  Decrypted: {aes_dec(KEY, iv, ct)}")

print("\n[Security Analysis]")
print("  AES-256-CFB : confidentiality (attacker can't read)")
print("  HMAC-SHA256 : integrity (attacker can't modify undetected)")
print("  OWASP A02   : Cryptographic Failures – mitigated")
print("  OWASP A08   : Data Integrity Failures – mitigated")