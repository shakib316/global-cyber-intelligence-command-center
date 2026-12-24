#!/usr/bin/env python3
"""Generate a P-256 Web Push VAPID key pair for local server setup."""
import base64
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

key = ec.generate_private_key(ec.SECP256R1())
private_pem = key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption())
Path("vapid_private.pem").write_bytes(private_pem)
numbers = key.public_key().public_numbers()
public_bytes = b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
print("VAPID_PUBLIC_KEY=" + b64url(public_bytes))
print("VAPID_PRIVATE_KEY=/run/secrets/vapid_private.pem")
print("Private key saved to vapid_private.pem. Keep it secret and do not commit it.")
