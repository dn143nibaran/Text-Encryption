#!/usr/bin/env python3
"""
Cybersecurity Text Encryption Tool
Algorithms: AES-CBC (PBKDF2), DES-CBC (PBKDF2), RSA-HYBRID (RSA-OAEP + AES-GCM)

Requirements:
    pip install pycryptodome

Notes:
- AES & DES use password-derived keys via PBKDF2-HMAC(SHA-256).
- RSA uses OAEP for wrapping a random AES key; data encrypted with AES-GCM.
- All outputs are JSON so you can save/share ciphertext packages.
- This is an educational reference; for production, consider authenticated
  modes everywhere and strong key handling policies.
"""

import base64
import json
import os
import sys
from dataclasses import dataclass
from typing import Tuple

from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import pad, unpad


# ---------- helpers ----------

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))


def pbkdf2_key(password: str, salt: bytes, dk_len: int, iterations: int = 200_000) -> bytes:
    return PBKDF2(password, salt, dkLen=dk_len, count=iterations, hmac_hash_module=None)


def write_file(path: str, data: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)


def read_file(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


# ---------- AES (CBC + PKCS7) ----------

def aes_encrypt(plaintext: str, password: str) -> dict:
    salt = get_random_bytes(16)
    key = pbkdf2_key(password, salt, dk_len=32)  # 256-bit AES
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return {
        "scheme": "AES-CBC-PBKDF2",
        "salt": b64e(salt),
        "iv": b64e(iv),
        "ciphertext": b64e(ct),
        "kdf": {"name": "PBKDF2-HMAC-SHA256", "iterations": 200000, "dkLen": 32},
        "meta": {"encoding": "utf-8"},
    }


def aes_decrypt(package: dict, password: str) -> str:
    salt = b64d(package["salt"])
    iv = b64d(package["iv"])
    ct = b64d(package["ciphertext"])
    dk_len = int(package.get("kdf", {}).get("dkLen", 32))
    iterations = int(package.get("kdf", {}).get("iterations", 200000))
    key = PBKDF2(password, salt, dkLen=dk_len, count=iterations, hmac_hash_module=None)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    return pt.decode("utf-8")


# ---------- DES (CBC + PKCS7) ----------

def des_encrypt(plaintext: str, password: str) -> dict:
    salt = get_random_bytes(16)
    key = pbkdf2_key(password, salt, dk_len=8)  # 64-bit DES key (56 bits effective)
    iv = get_random_bytes(8)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext.encode("utf-8"), DES.block_size))
    return {
        "scheme": "DES-CBC-PBKDF2",
        "salt": b64e(salt),
        "iv": b64e(iv),
        "ciphertext": b64e(ct),
        "kdf": {"name": "PBKDF2-HMAC-SHA256", "iterations": 200000, "dkLen": 8},
        "meta": {"encoding": "utf-8"},
    }


def des_decrypt(package: dict, password: str) -> str:
    salt = b64d(package["salt"])
    iv = b64d(package["iv"])
    ct = b64d(package["ciphertext"])
    dk_len = int(package.get("kdf", {}).get("dkLen", 8))
    iterations = int(package.get("kdf", {}).get("iterations", 200000))
    key = PBKDF2(password, salt, dkLen=dk_len, count=iterations, hmac_hash_module=None)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), DES.block_size)
    return pt.decode("utf-8")


# ---------- RSA-HYBRID (RSA-OAEP + AES-GCM) ----------

def rsa_generate_keys(bits: int = 2048) -> Tuple[str, str]:
    key = RSA.generate(bits)
    private_pem = key.export_key().decode("utf-8")
    public_pem = key.publickey().export_key().decode("utf-8")
    return private_pem, public_pem


def rsa_hybrid_encrypt(plaintext: str, public_pem: str) -> dict:
    # 1) Random AES key for data
    aes_key = get_random_bytes(32)  # 256-bit AES
    aes_cipher = AES.new(aes_key, AES.MODE_GCM)  # authenticated encryption
    ciphertext, tag = aes_cipher.encrypt_and_digest(plaintext.encode("utf-8"))

    # 2) Wrap AES key with recipient's RSA public key (OAEP)
    rsa_key = RSA.import_key(public_pem)
    rsa_cipher = PKCS1_OAEP.new(rsa_key)
    enc_key = rsa_cipher.encrypt(aes_key)

    return {
        "scheme": "RSA-OAEP + AES-GCM",
        "enc_key": b64e(enc_key),
        "nonce": b64e(aes_cipher.nonce),
        "tag": b64e(tag),
        "ciphertext": b64e(ciphertext),
        "meta": {"encoding": "utf-8", "rsa_bits": rsa_key.size_in_bits()},
    }


def rsa_hybrid_decrypt(package: dict, private_pem: str) -> str:
    rsa_key = RSA.import_key(private_pem)
    rsa_cipher = PKCS1_OAEP.new(rsa_key)
    aes_key = rsa_cipher.decrypt(b64d(package["enc_key"]))

    aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=b64d(package["nonce"]))
    pt = aes_cipher.decrypt_and_verify(b64d(package["ciphertext"]), b64d(package["tag"]))
    return pt.decode("utf-8")


# ---------- CLI ----------

BANNER = r"""
===============================
  TEXT ENCRYPTION TOOL (AES/DES/RSA)
===============================
"""

MENU = """
Choose an option:
  1) AES Encrypt (password)
  2) AES Decrypt (password)
  3) DES Encrypt (password)
  4) DES Decrypt (password)
  5) RSA Generate Keypair
  6) RSA Encrypt (public key PEM)
  7) RSA Decrypt (private key PEM)
  8) Exit
"""

def prompt(msg: str) -> str:
    return input(msg).strip()


def save_json_prompt(obj: dict) -> None:
    choice = prompt("Save to file? (y/n): ").lower()
    if choice == "y":
        path = prompt("Output file path (e.g., out.json): ")
        write_file(path, json.dumps(obj, indent=2))
        print(f"Saved -> {path}")
    else:
        print(json.dumps(obj, indent=2))


def read_json_prompt() -> dict:
    src = prompt("Enter JSON (or file path ending with .json): ")
    if os.path.exists(src) and src.lower().endswith(".json"):
        return json.loads(read_file(src))
    try:
        return json.loads(src)
    except json.JSONDecodeError:
        print("Invalid JSON or file path.")
        sys.exit(1)


def main():
    print(BANNER)
    while True:
        print(MENU)
        choice = prompt("Your choice: ")
        try:
            if choice == "1":
                text = prompt("Plaintext: ")
                pw = prompt("Password: ")
                pkg = aes_encrypt(text, pw)
                save_json_prompt(pkg)

            elif choice == "2":
                pkg = read_json_prompt()
                pw = prompt("Password: ")
                pt = aes_decrypt(pkg, pw)
                print(f"\nDecrypted plaintext:\n{pt}\n")

            elif choice == "3":
                text = prompt("Plaintext: ")
                pw = prompt("Password: ")
                pkg = des_encrypt(text, pw)
                save_json_prompt(pkg)

            elif choice == "4":
                pkg = read_json_prompt()
                pw = prompt("Password: ")
                pt = des_decrypt(pkg, pw)
                print(f"\nDecrypted plaintext:\n{pt}\n")

            elif choice == "5":
                bits_in = prompt("Key size bits (default 2048): ")
                bits = int(bits_in) if bits_in else 2048
                prv, pub = rsa_generate_keys(bits)
                priv_path = prompt("Save PRIVATE key to (e.g., private.pem): ")
                pub_path = prompt("Save PUBLIC key to (e.g., public.pem): ")
                write_file(priv_path, prv)
                write_file(pub_path, pub)
                print(f"Saved keys -> {priv_path}, {pub_path}")

            elif choice == "6":
                text = prompt("Plaintext: ")
                pub_path_or_text = prompt("Public key PEM (or file path): ")
                if os.path.exists(pub_path_or_text):
                    pub_pem = read_file(pub_path_or_text)
                else:
                    pub_pem = pub_path_or_text
                pkg = rsa_hybrid_encrypt(text, pub_pem)
                save_json_prompt(pkg)

            elif choice == "7":
                pkg = read_json_prompt()
                priv_path_or_text = prompt("Private key PEM (or file path): ")
                if os.path.exists(priv_path_or_text):
                    priv_pem = read_file(priv_path_or_text)
                else:
                    priv_pem = priv_path_or_text
                pt = rsa_hybrid_decrypt(pkg, priv_pem)
                print(f"\nDecrypted plaintext:\n{pt}\n")

            elif choice == "8":
                print("Bye!")
                break

            else:
                print("Invalid choice. Try again.")

        except (ValueError, KeyError) as e:
            print(f"[Error] {e}")
        except Exception as e:
            # Keep errors visible for learning; in production you'd handle/log properly.
            print(f"[Unexpected Error] {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
