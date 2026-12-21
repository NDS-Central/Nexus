"""Thin wrappers around AWS (Secrets Manager, SES, SNS). Each has a simple in-memory twin for tests."""
import logging
from datetime import date
from typing import List, Optional

import base64

from cryptography.hazmat.primitives import serialization

from license_core import NEVER_EXPIRES, make_key

log = logging.getLogger("licensing")


class KeySigner:
    """Signs license keys with an Ed25519 private key object."""

    def __init__(self, private_key):
        self._key = private_key
        self.public_key_b64 = base64.b64encode(
            private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()

    def sign(self, licensee: str, expiry: date, edition: str) -> str:
        return make_key(self._key, licensee, expiry, edition)


class SecretsManagerSigner(KeySigner):
    """
    Loads the PEM private key from AWS Secrets Manager once per warm Lambda.

    The key is then in the function's memory, and anyone who may read the secret can copy it and issue licenses
    offline for ever. Prefer KmsSigner. If this is used: encrypt the secret with a dedicated customer-managed KMS
    key, give it a resource policy that allows only this function's role, and alert on GetSecretValue in CloudTrail.
    The secret may be the PEM itself, or JSON {"pem": "...", "passphrase": "..."} for a passphrase-protected PEM.
    """

    def __init__(self, secret_id: str, client=None):
        if client is None:
            import boto3
            client = boto3.client("secretsmanager")
        raw = client.get_secret_value(SecretId=secret_id)["SecretString"]
        passphrase = None
        if raw.lstrip().startswith("{"):
            import json
            doc = json.loads(raw)
            raw, passphrase = doc["pem"], (doc.get("passphrase") or None)
        super().__init__(serialization.load_pem_private_key(
            raw.encode("utf-8"), password=passphrase.encode("utf-8") if passphrase else None))


class _KmsEd25519Key:
    """Looks like an Ed25519 private key to make_key(), but the key stays inside AWS KMS: sign() asks KMS."""

    def __init__(self, key_id: str, client):
        self._key_id, self._client = key_id, client
        self._public = serialization.load_der_public_key(client.get_public_key(KeyId=key_id)["PublicKey"])

    def sign(self, data: bytes) -> bytes:
        return self._client.sign(KeyId=self._key_id, Message=data, MessageType="RAW",
                                 SigningAlgorithm="ED25519_SHA_512")["Signature"]

    def public_key(self):
        return self._public


class KmsSigner(KeySigner):
    """
    Signs with a non-exportable asymmetric key in AWS KMS (key spec ECC_NIST_EDWARDS25519, usage SIGN_VERIFY).
    The function's role needs only kms:Sign and kms:GetPublicKey on that key; nobody, including this code, can
    read the private key, and every signature is recorded in CloudTrail.
    """

    def __init__(self, key_id: str, client=None):
        if client is None:
            import boto3
            client = boto3.client("kms")
        super().__init__(_KmsEd25519Key(key_id, client))


def load_webhook_secrets(secret_id: str, client=None) -> List[str]:
    """The Stripe webhook secret(s). Comma-separate several to rotate without downtime."""
    if client is None:
        import boto3
        client = boto3.client("secretsmanager")
    raw = client.get_secret_value(SecretId=secret_id)["SecretString"].strip()
    return [s.strip() for s in raw.split(",") if s.strip()]


EMAIL_BODY = """Hello,

Thank you for {what}. Your NexusOrchestrator license key is below.

{key}

Licensed to: {licensee}
Edition:     {edition}
Valid:       {valid}

To apply it:
  1. Sign in to NexusOrchestrator as an administrator.
  2. Open "Vault & Access Control" and find the "License" card.
  3. Click "Apply / Replace key", paste the key, and click "Apply".
  4. The card should show your licensee, edition and expiry date.

If you see an error message, reply to this email with the message and we will help.
"""


def render_email(licensee: str, edition: str, expiry: date, key: str, renewal: bool) -> tuple:
    names = {"STD": "Standard", "ENT": "Enterprise"}
    valid = "never expires (perpetual)" if expiry == NEVER_EXPIRES else f"through {expiry.isoformat()}"
    subject = "Your NexusOrchestrator license key" + (" (renewal)" if renewal else "")
    body = EMAIL_BODY.format(what="renewing" if renewal else "your purchase", key=key, licensee=licensee,
                             edition=names.get(edition, edition), valid=valid)
    return subject, body


class SesMailer:
    def __init__(self, sender: str, bcc: Optional[str] = None, client=None):
        if client is None:
            import boto3
            client = boto3.client("ses")
        self.client, self.sender, self.bcc = client, sender, bcc

    def send_key(self, *, to, licensee, edition, expiry, key, renewal):
        subject, body = render_email(licensee, edition, expiry, key, renewal)
        dest = {"ToAddresses": [to]}
        if self.bcc:
            dest["BccAddresses"] = [self.bcc]
        self.client.send_email(Source=self.sender, Destination=dest,
                               Message={"Subject": {"Data": subject}, "Body": {"Text": {"Data": body}}})


class MemoryMailer:
    def __init__(self):
        self.sent = []

    def send_key(self, **kw):
        self.sent.append(kw)


class SnsAlert:
    def __init__(self, topic_arn: str, client=None):
        if client is None:
            import boto3
            client = boto3.client("sns")
        self.client, self.topic_arn = client, topic_arn

    def __call__(self, subject: str, message: str) -> bool:
        """True if the alert was published. Never raises: an alert failure must not hide the original problem."""
        try:
            self.client.publish(TopicArn=self.topic_arn, Subject=subject[:100], Message=message)
            return True
        except Exception:
            log.exception("Could not publish staff alert: %s", subject)
            return False


class ListAlert:
    def __init__(self):
        self.items = []

    def __call__(self, subject: str, message: str) -> bool:
        self.items.append((subject, message))
        return True
