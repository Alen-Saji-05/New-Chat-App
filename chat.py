"""
Encrypted Chat App - Alice & Bob (two windows)
Encryption : AES-256-CFB with 16-byte IV
Integrity  : HMAC-SHA256
Key exchange: RSA-2048 OAEP
"""
import os, hmac, hashlib, threading, queue, tkinter as tk
from cryptography.hazmat.primitives.asymmetric import rsa, padding as ap
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
 
# ── RSA helpers ──────────────────────────────────────────────
def gen_rsa():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()
 
def rsa_enc(pub, data):
    return pub.encrypt(data, ap.OAEP(mgf=ap.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
 
def rsa_dec(priv, ct):
    return priv.decrypt(ct, ap.OAEP(mgf=ap.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
 
# ── AES-256-CFB helpers ──────────────────────────────────────
def aes_enc(key, plaintext):
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    ct = cipher.encryptor().update(plaintext.encode())
    return iv, ct
 
def aes_dec(key, iv, ct):
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    return cipher.decryptor().update(ct).decode()
 
# ── HMAC-SHA256 ───────────────────────────────────────────────
def make_hmac(hkey, data):
    return hmac.new(hkey, data, hashlib.sha256).digest()
 
def check_hmac(hkey, data, tag):
    return hmac.compare_digest(make_hmac(hkey, data), tag)
 
# ── Key exchange ──────────────────────────────────────────────
alice_priv, alice_pub = gen_rsa()
bob_priv,   bob_pub   = gen_rsa()
 
aes_key  = os.urandom(32)
hmac_key = os.urandom(32)
 
# Alice sends keys to Bob via RSA
bob_aes  = rsa_dec(bob_priv,  rsa_enc(bob_pub, aes_key))
bob_hmac = rsa_dec(bob_priv,  rsa_enc(bob_pub, hmac_key))
 
# Shared queues (simulate network)
alice_inbox = queue.Queue()
bob_inbox   = queue.Queue()
 
# ── Chat window ───────────────────────────────────────────────
class ChatWindow:
    def __init__(self, name, color, enc_key, hmac_k, out_q, in_q):
        self.name   = name
        self.enc    = enc_key
        self.hmac   = hmac_k
        self.out_q  = out_q
        self.in_q   = in_q
 
        self.root = tk.Tk()
        self.root.title(name)
        self.root.geometry("380x480")
        self.root.configure(bg="#f5f5f5")
 
        tk.Label(self.root, text=name, bg=color, fg="white",
                 font=("Courier", 13, "bold"), pady=6).pack(fill=tk.X)
 
        self.log = tk.Text(self.root, state=tk.DISABLED, bg="white",
                           font=("Courier", 10), relief=tk.FLAT, bd=8)
        self.log.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)
        self.log.tag_config("sent",  foreground="#1a6e2e")
        self.log.tag_config("recv",  foreground="#154f9e")
        self.log.tag_config("sys",   foreground="#888888")
        self.log.tag_config("warn",  foreground="#c0392b")
 
        frame = tk.Frame(self.root, bg="#f5f5f5")
        frame.pack(fill=tk.X, padx=8, pady=(0,8))
        self.entry = tk.Entry(frame, font=("Courier", 11))
        self.entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.entry.bind("<Return>", lambda e: self.send())
        tk.Button(frame, text="Send", command=self.send,
                  bg=color, fg="white", relief=tk.FLAT,
                  font=("Courier", 10), padx=10).pack(side=tk.LEFT, padx=(6,0))
 
        self.print("sys", f"Secure channel ready. AES-256-CFB + HMAC-SHA256\n")
        self.root.after(100, self.poll)
 
    def print(self, tag, msg):
        self.log.config(state=tk.NORMAL)
        self.log.insert(tk.END, msg + "\n", tag)
        self.log.config(state=tk.DISABLED)
        self.log.see(tk.END)
 
    def send(self):
        text = self.entry.get().strip()
        if not text: return
        self.entry.delete(0, tk.END)
        iv, ct = aes_enc(self.enc, text)
        tag    = make_hmac(self.hmac, iv + ct)
        self.out_q.put({"iv": iv, "ct": ct, "tag": tag})
        self.print("sent", f"You: {text}")
        self.print("sys",  f"  [encrypted {len(ct)}B | IV:{iv.hex()[:8]}... | HMAC:{tag.hex()[:8]}...]")
 
    def poll(self):
        try:
            pkt = self.in_q.get_nowait()
            iv, ct, tag = pkt["iv"], pkt["ct"], pkt["tag"]
            if not check_hmac(self.hmac, iv + ct, tag):
                self.print("warn", "!! HMAC FAILED – message dropped (tampered?)")
            else:
                msg = aes_dec(self.enc, iv, ct)
                self.print("recv", f"Other: {msg}")
                self.print("sys",  f"  [HMAC OK | decrypted OK]")
        except queue.Empty:
            pass
        self.root.after(100, self.poll)
 
    def run(self):
        self.root.mainloop()
 
# ── Launch two windows in separate threads ────────────────────
alice_win = ChatWindow("Alice", "#2d6a4f", aes_key,  hmac_key, bob_inbox, alice_inbox)
bob_win   = ChatWindow("Bob",   "#1d3557", bob_aes,  bob_hmac, alice_inbox, bob_inbox)
 
t = threading.Thread(target=bob_win.run, daemon=True)
t.start()
alice_win.run()