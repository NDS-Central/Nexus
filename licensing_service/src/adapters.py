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
    """Loads the PEM private key from AWS Secrets Manager once per warm Lambda."""

    def __init__(self, secret_id: str, client=None):
        if client is None:
            import boto3
            client = boto3.client("secretsmanager")
        pem = client.get_secret_value(SecretId=secret_id)["SecretString"].encode("utf-8")
        super().__init__(serialization.load_pem_private_key(pem, password=None))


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
