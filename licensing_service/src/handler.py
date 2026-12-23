"""AWS Lambda entry point (API Gateway HTTP API, payload format 2.0)."""
import base64
import json
import logging
import os
import time

import adapters
import service
import store as store_mod
import stripe_verify

log = logging.getLogger("licensing")
log.setLevel(logging.INFO)

_deps = None


def _price_table():
    """Optional {"ENT:1y": 120000, ...} (amounts in the smallest currency unit) from PRICE_TABLE_JSON."""
    raw = (os.environ.get("PRICE_TABLE_JSON") or "").strip()
    if not raw:
        return None
    table = json.loads(raw)
    if not isinstance(table, dict):
        raise ValueError("PRICE_TABLE_JSON must be a JSON object such as {\"ENT:1y\": 120000}.")
    return table


def _build_deps():
    # Preferred: the signing key never leaves AWS KMS (SIGNING_KMS_KEY_ID); the function can ask KMS to sign
    # but cannot read the key, and every use is in CloudTrail. Fallback: the PEM in Secrets Manager.
    kms_key = (os.environ.get("SIGNING_KMS_KEY_ID") or "").strip()
    signer = adapters.KmsSigner(kms_key) if kms_key else adapters.SecretsManagerSigner(os.environ["SIGNING_SECRET_ARN"])
    return {
        "store": store_mod.DynamoStore(os.environ["TABLE_NAME"]),
        "signer": signer,
        "mailer": adapters.SesMailer(os.environ["SENDER_EMAIL"], bcc=os.environ.get("BCC_EMAIL") or None),
        "alert": adapters.SnsAlert(os.environ["ALERT_TOPIC_ARN"]),
        "webhook_secrets": adapters.load_webhook_secrets(os.environ["STRIPE_WEBHOOK_SECRET_ARN"]),
        # Used when a signature does not verify: a warm function keeps its secrets between calls, so a rotated Stripe secret is picked up here.
        "reload_secrets": lambda: adapters.load_webhook_secrets(os.environ["STRIPE_WEBHOOK_SECRET_ARN"]),
        # Only a test stack sets this. In production a test-mode payment never produces a key.
        "allow_test_events": (os.environ.get("ALLOW_TEST_EVENTS") or "").strip().lower() == "true",
        "price_table": _price_table(),
    }


def _resp(status: int, body: dict):
    return {"statusCode": status, "headers": {"Content-Type": "application/json"}, "body": json.dumps(body)}


def process_webhook(raw_body: bytes, signature_header: str, deps: dict) -> dict:
    """Pure function used by the Lambda and by tests. Returns an API response dict."""
    try:
        try:
            stripe_verify.verify(raw_body, signature_header, deps["webhook_secrets"])
        except stripe_verify.SignatureError:
            reload = deps.get("reload_secrets")
            # At most once a minute, so forged requests cannot turn into a stream of Secrets Manager calls.
            if reload is None or time.time() - deps.get("_secrets_loaded_at", 0) < 60:
                raise
            deps["_secrets_loaded_at"] = time.time()
            deps["webhook_secrets"] = reload()
            stripe_verify.verify(raw_body, signature_header, deps["webhook_secrets"])
    except stripe_verify.SignatureError as e:
        log.warning("Rejected webhook: %s", e)
        return _resp(400, {"error": "invalid signature"})
    try:
        evt = json.loads(raw_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return _resp(400, {"error": "invalid json"})
    try:
        out = service.handle_event(evt, store=deps["store"], signer=deps["signer"], mailer=deps["mailer"], alert=deps["alert"],
                                   allow_test_events=bool(deps.get("allow_test_events")), price_table=deps.get("price_table"))
        log.info("event %s -> %s", evt.get("id"), out.get("result"))
        return _resp(200, out)
    except Exception as e:  # temporary failure: tell Stripe to retry, and tell staff
        log.exception("Failed processing event %s", evt.get("id"))
        deps["alert"]("Licensing: failed to process a payment event",
                      f"Stripe event {evt.get('id')} failed with {type(e).__name__}. Stripe will retry automatically. "
                      "If this keeps happening, issue the key by hand (Phase 1 runbook) and check the logs.")
        return _resp(500, {"error": "processing failed; will be retried"})


def lambda_handler(event, context):
    global _deps
    method = ((event.get("requestContext") or {}).get("http") or {}).get("method", "")
    path = event.get("rawPath", "")
    if method == "GET" and path.endswith("/health"):
        return _resp(200, {"ok": True})
    if method == "POST" and path.endswith("/webhook/stripe"):
        if _deps is None:
            _deps = _build_deps()
        body = event.get("body") or ""
        raw = base64.b64decode(body) if event.get("isBase64Encoded") else body.encode("utf-8")
        headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        return process_webhook(raw, headers.get("stripe-signature", ""), _deps)
    return _resp(404, {"error": "not found"})
