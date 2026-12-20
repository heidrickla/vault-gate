# Register one account on a Vaultwarden the way a Bitwarden client does (for packaging/test-compose-vm-inner.sh):
# python3 vaultwarden-register.py <base url> <email> <master password file> <CA file>
import base64, hashlib, hmac, json, os, ssl, sys, urllib.request
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

base, email, pwfile, ca = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
pw = open(pwfile).read().encode()
iters = 600000
b64 = lambda b: base64.b64encode(b).decode()
mk = hashlib.pbkdf2_hmac("sha256", pw, email.lower().encode(), iters, 32)
mph = b64(hashlib.pbkdf2_hmac("sha256", mk, pw, 1, 32))
enc = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(mk)
mac = HKDFExpand(hashes.SHA256(), 32, b"mac").derive(mk)

def encstr(data, k_enc, k_mac):
    iv = os.urandom(16)
    p = padding.PKCS7(128).padder()
    ct = Cipher(algorithms.AES(k_enc), modes.CBC(iv)).encryptor()
    ct = ct.update(p.update(data) + p.finalize()) + ct.finalize()
    return "2.%s|%s|%s" % (b64(iv), b64(ct), b64(hmac.new(k_mac, iv + ct, "sha256").digest()))

sym = os.urandom(64)
key = encstr(sym, enc, mac)
priv = rsa.generate_private_key(65537, 2048)
pub = b64(priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
epriv = encstr(priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), sym[:32], sym[32:])
ctx = ssl.create_default_context(cafile=ca)

def post(path, body):
    r = urllib.request.Request(base + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, context=ctx) as f:
            return f.status, f.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

st, tok = post("/identity/accounts/register/send-verification-email", {"email": email, "name": "gate", "receiveMarketingEmails": False})
print("send-verification-email", st, "token length", len(tok))
tok = tok.strip().strip('"')
body = {"email": email, "emailVerificationToken": tok, "masterPasswordHash": mph, "masterPasswordHint": None, "userSymmetricKey": key,
        "userAsymmetricKeys": {"publicKey": pub, "encryptedPrivateKey": epriv},
        "kdf": 0, "kdfIterations": iters, "kdfMemory": None, "kdfParallelism": None}
st, out = post("/identity/accounts/register/finish", body)
print("register/finish", st, out[:300] if st != 200 else "")
sys.exit(0 if st == 200 else 1)
