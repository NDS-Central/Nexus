"""
Offline tests for the Phase 2 licensing service (licensing_service/src). No AWS, no Stripe, no network:
uses in-memory stores and hand-made Stripe events signed with a test secret.

Usage:  python test_licensing_service.py        Exit code: 0 = all passed, 1 = failures.
"""
import hashlib
import hmac
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "licensing_service" / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

import adapters  # noqa: E402
import handler  # noqa: E402
import license_core as LC  # noqa: E402
import orders  # noqa: E402
import service  # noqa: E402
import store as store_mod  # noqa: E402
import stripe_verify  # noqa: E402

FAILS = []
SECRET = "whsec_test_secret"


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def epoch(d: date) -> int:
    from datetime import datetime, timezone
    return int(datetime(d.year, d.month, d.day, 12, tzinfo=timezone.utc).timestamp())


def checkout_event(eid="evt_1", licensee="acme", edition="ENT", term="1y", paid=date(2026, 12, 8), email="boss@acme.com", payment_status="paid", meta=None):
    md = {"licensee": licensee, "edition": edition, "term": term} if meta is None else meta
    return {"id": eid, "type": "checkout.session.completed", "created": epoch(paid), "data": {"object": {
        "id": "cs_" + eid, "mode": "payment", "payment_status": payment_status, "created": epoch(paid), "metadata": md,
        "customer_details": {"email": email}, "amount_total": 120000, "currency": "usd"}}}


def renewal_event(eid="evt_r1", licensee="ACME", edition="ENT", term="1y", paid=date(2027, 11, 1), reason="subscription_cycle"):
    return {"id": eid, "type": "invoice.paid", "created": epoch(paid), "data": {"object": {
        "id": "in_" + eid, "billing_reason": reason, "customer_email": "boss@acme.com", "amount_paid": 120000, "currency": "usd",
        "created": epoch(paid), "status_transitions": {"paid_at": epoch(paid)},
        "subscription_details": {"metadata": {"licensee": licensee, "edition": edition, "term": term}}, "lines": {"data": []}}}}


def make_deps(fail_sign_times=0, fail_mail_times=0):
    priv = Ed25519PrivateKey.generate()
    signer = adapters.KeySigner(priv)
    state = {"sign": fail_sign_times, "mail": fail_mail_times}
    real_sign = signer.sign

    def flaky_sign(*a, **k):
        if state["sign"] > 0:
            state["sign"] -= 1
            raise RuntimeError("secrets manager unavailable")
        return real_sign(*a, **k)
    signer.sign = flaky_sign
    mailer = adapters.MemoryMailer()
    real_send = mailer.send_key

    def flaky_send(**k):
        if state["mail"] > 0:
            state["mail"] -= 1
            raise RuntimeError("ses throttled")
        return real_send(**k)
    mailer.send_key = flaky_send
    return dict(store=store_mod.MemoryStore(), signer=signer, mailer=mailer, alert=adapters.ListAlert(), webhook_secrets=[SECRET]), priv


def run(evt, deps):
    return service.handle_event(evt, store=deps["store"], signer=deps["signer"], mailer=deps["mailer"], alert=deps["alert"])


def sign_header(payload: bytes, secret=SECRET, ts=None):
    import time
    ts = int(time.time()) if ts is None else ts
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


class _CondFail(Exception):
    response = {"Error": {"Code": "ConditionalCheckFailedException"}}


class FakeTable:
    """Just enough of a DynamoDB Table for DynamoStore: get_item, put_item with attribute_not_exists, update_item SET."""

    def __init__(self):
        self.items = {}

    def get_item(self, Key, ConsistentRead=False):
        it = self.items.get(Key["pk"])
        return {"Item": dict(it)} if it else {}

    def put_item(self, Item, ConditionExpression=None):
        if ConditionExpression == "attribute_not_exists(pk)" and Item["pk"] in self.items:
            raise _CondFail()
        self.items[Item["pk"]] = dict(Item)

    def update_item(self, Key, UpdateExpression, ExpressionAttributeNames=None, ExpressionAttributeValues=None,
                    ConditionExpression=None):
        names = ExpressionAttributeNames or {}
        vals = ExpressionAttributeValues or {}
        assert UpdateExpression.startswith("SET ")
        item = self.items.get(Key["pk"])
        if ConditionExpression is not None:
            assert ConditionExpression == "attribute_not_exists(current_expiry) OR current_expiry < :e", ConditionExpression
            if item and "current_expiry" in item and not (item["current_expiry"] < vals[":e"]):
                raise _CondFail()
        if item is None:  # like DynamoDB, update_item creates the item when it does not exist
            item = self.items[Key["pk"]] = {"pk": Key["pk"]}
        for part in UpdateExpression[4:].split(","):
            lhs, rhs = [x.strip() for x in part.split("=")]
            item[names.get(lhs, lhs)] = vals[rhs]


def main():
    # --- the service copy of the key code must match the app's
    a = (ROOT / "app" / "license.py").read_text(encoding="utf-8").replace("\r\n", "\n")
    b = (ROOT / "licensing_service" / "src" / "license_core.py").read_text(encoding="utf-8").replace("\r\n", "\n")
    check("licensing_service/src/license_core.py is identical to app/license.py (copy it again if you changed the app's)", a == b)

    # --- webhook signature
    body = b'{"x":1}'
    now = 1_800_000_000
    good = sign_header(body, ts=now)
    try:
        stripe_verify.verify(body, good, [SECRET], now=now); check("valid signature accepted", True)
    except stripe_verify.SignatureError as e:
        check("valid signature accepted", False, str(e))
    for label, hdr, pl, secs, at in (
        ("tampered body", good, b'{"x":2}', [SECRET], now),
        ("wrong secret", good, body, ["whsec_other"], now),
        ("old timestamp (replay)", good, body, [SECRET], now + 3600),
        ("missing header", "", body, [SECRET], now),
        ("garbage header", "nonsense", body, [SECRET], now),
    ):
        try:
            stripe_verify.verify(pl, hdr, secs, now=at); check(f"{label} rejected", False)
        except stripe_verify.SignatureError:
            check(f"{label} rejected", True)
    try:
        stripe_verify.verify(body, good, ["whsec_old", SECRET], now=now); check("second (rotated) secret accepted", True)
    except stripe_verify.SignatureError:
        check("second (rotated) secret accepted", False)

    # --- expiry rules (match the Phase 1 runbook examples)
    check("new customer: paid 2026-12-08, 1y -> 2027-12-07", orders.compute_expiry("1y", date(2026, 12, 8), None) == date(2027, 12, 7))
    check("renewal while valid extends from old expiry (2027-12-07 -> 2028-12-07)", orders.compute_expiry("1y", date(2027, 11, 1), date(2027, 12, 7)) == date(2028, 12, 7))
    check("lapsed customer restarts from the payment date", orders.compute_expiry("1y", date(2028, 3, 1), date(2027, 12, 7)) == date(2029, 2, 28))
    check("2y term", orders.compute_expiry("2y", date(2026, 12, 8), None) == date(2028, 12, 7))
    check("Feb 29 handled", orders.compute_expiry("1y", date(2027, 1, 1), date(2028, 2, 29)) == date(2029, 2, 28))
    check("perpetual -> never-expires date", orders.compute_expiry("perpetual", date(2026, 12, 8), None) == LC.NEVER_EXPIRES)
    try:
        orders.compute_expiry("1y", date(2026, 12, 8), LC.NEVER_EXPIRES); check("term purchase by a perpetual customer needs a human", False)
    except orders.NeedsManual:
        check("term purchase by a perpetual customer needs a human", True)

    # --- first purchase issues a valid, emailed key
    deps, priv = make_deps()
    out = run(checkout_event(), deps)
    check("purchase issued and emailed", out["result"] == "issued" and out["emailed"] and len(deps["mailer"].sent) == 1, out)
    sent = deps["mailer"].sent[0]
    lic = LC.parse_key(sent["key"], public_key_b64=deps["signer"].public_key_b64)
    check("emailed key verifies and matches the order", (lic.licensee, lic.edition, lic.expires_on) == ("ACME", "ENT", date(2027, 12, 7)), lic)
    check("email goes to the paying customer", sent["to"] == "boss@acme.com")
    subject, text = adapters.render_email("ACME", "ENT", date(2027, 12, 7), sent["key"], False)
    check("email text contains key and apply steps", sent["key"] in text and "Apply / Replace key" in text and "2027-12-07" in text)
    check("customer record holds the current expiry", deps["store"].get_customer("ACME")["current_expiry"] == "2027-12-07")
    check("no card or bank fields are stored", not any(k for o in deps["store"].orders.values() for k in o if "card" in k or "bank" in k or "iban" in k))

    # --- duplicates and retries
    out = run(checkout_event(), deps)
    check("replayed event does nothing (no second email)", out["result"] == "duplicate" and len(deps["mailer"].sent) == 1, out)

    # --- renewal extends from old expiry and sends a renewal email
    out = run(renewal_event(), deps)
    lic = LC.parse_key(deps["mailer"].sent[-1]["key"], public_key_b64=deps["signer"].public_key_b64)
    check("renewal extends from the old expiry", out["result"] == "issued" and lic.expires_on == date(2028, 12, 7), (out, lic))
    check("renewal email is flagged as renewal", deps["mailer"].sent[-1]["renewal"] is True)
    check("first invoice of a subscription is ignored (checkout event handles it)", run(renewal_event("evt_x", reason="subscription_create"), deps)["result"] == "ignored")

    # --- perpetual purchase
    deps2, _ = make_deps()
    run(checkout_event("evt_p", licensee="FOREVER", term="perpetual"), deps2)
    lic = LC.parse_key(deps2["mailer"].sent[0]["key"], public_key_b64=deps2["signer"].public_key_b64)
    check("perpetual purchase gives a never-expires key", lic.perpetual and lic.licensee == "FOREVER", lic)

    # --- resume after temporary failures: exactly one key, one email
    deps3, _ = make_deps(fail_sign_times=1)
    evt = checkout_event("evt_s")
    try:
        run(evt, deps3); check("signing failure raises (so Stripe retries)", False)
    except RuntimeError:
        check("signing failure raises (so Stripe retries)", True)
    out = run(evt, deps3)
    check("retry after signing failure issues exactly one key and one email", out["result"] == "issued" and len(deps3["mailer"].sent) == 1, out)

    deps4, _ = make_deps(fail_mail_times=1)
    evt = checkout_event("evt_m")
    try:
        run(evt, deps4); check("email failure raises (so Stripe retries)", False)
    except RuntimeError:
        check("email failure raises (so Stripe retries)", True)
    key_first = deps4["store"].get_order("evt_m")["key"]
    out = run(evt, deps4)
    check("retry after email failure resends the SAME key once", out["result"] == "issued" and len(deps4["mailer"].sent) == 1 and deps4["mailer"].sent[0]["key"] == key_first, out)

    # --- things we must not guess
    deps5, _ = make_deps()
    for label, evt in (
        ("missing edition", checkout_event("e1", meta={"licensee": "ACME", "term": "1y"})),
        ("bad licensee", checkout_event("e2", licensee="bad code!")),
        ("bad term", checkout_event("e3", term="forever")),
    ):
        out = run(evt, deps5)
        check(f"{label}: no key is guessed, staff are alerted", out["result"] == "needs_manual" and not deps5["mailer"].sent, out)
    check("alerts were raised", len(deps5["alert"].items) == 3)
    check("unpaid checkout ignored", run(checkout_event("e4", payment_status="unpaid"), deps5)["result"] == "ignored")
    check("unrelated event ignored", run({"id": "e5", "type": "customer.created", "data": {"object": {}}}, deps5)["result"] == "ignored")

    # licensee from a custom field
    ev = checkout_event("e6", meta={"edition": "STD", "term": "1y"})
    ev["data"]["object"]["custom_fields"] = [{"key": "licensee", "text": {"value": " zeta "}}]
    out = run(ev, deps5)
    check("licensee read from the checkout custom field", out["result"] == "issued" and out["licensee"] == "ZETA", out)

    # --- the Lambda-facing webhook function
    deps6, _ = make_deps()
    payload = json.dumps(checkout_event("evt_w")).encode()
    r = handler.process_webhook(payload, sign_header(payload), deps6)
    check("webhook: signed event -> 200 and key emailed", r["statusCode"] == 200 and len(deps6["mailer"].sent) == 1, r)
    r = handler.process_webhook(payload, sign_header(payload, secret="whsec_wrong"), deps6)
    check("webhook: bad signature -> 400, nothing happens", r["statusCode"] == 400 and len(deps6["mailer"].sent) == 1, r)
    deps7, _ = make_deps(fail_sign_times=1)
    payload = json.dumps(checkout_event("evt_f")).encode()
    r = handler.process_webhook(payload, sign_header(payload), deps7)
    check("webhook: temporary failure -> 500 (Stripe retries) and staff alerted", r["statusCode"] == 500 and len(deps7["alert"].items) == 1, r)
    r = handler.process_webhook(payload, sign_header(payload), deps7)
    check("webhook: Stripe's retry then succeeds", r["statusCode"] == 200 and len(deps7["mailer"].sent) == 1, r)
    resp = handler.lambda_handler({"requestContext": {"http": {"method": "GET"}}, "rawPath": "/health"}, None)
    check("health endpoint answers", resp["statusCode"] == 200)
    resp = handler.lambda_handler({"requestContext": {"http": {"method": "GET"}}, "rawPath": "/nope"}, None)
    check("unknown path -> 404", resp["statusCode"] == 404)

    # --- the DynamoDB store (against a minimal fake table)
    dd = store_mod.DynamoStore("t", table=FakeTable())
    o = {"event_id": "evt_d", "status": "pending", "licensee": "ACME", "edition": "ENT", "expiry": "2027-12-07", "email": None, "amount_cents": 5}
    check("dynamo: first create succeeds", dd.create_order(o) is True)
    check("dynamo: duplicate event id is refused (retry-safe)", dd.create_order(o) is False)
    check("dynamo: empty values are not written", "email" not in dd.table.items["ORDER#evt_d"])
    dd.mark_issued("evt_d", "NXO1-KEY"); dd.mark_emailed("evt_d")
    got = dd.get_order("evt_d")
    check("dynamo: status and key updates", got["status"] == "emailed" and got["key"] == "NXO1-KEY" and "issued_at" in got and "emailed_at" in got, got)
    dd.upsert_customer("ACME", date(2027, 12, 7), "ENT", "a@x.com")
    dd.upsert_customer("ACME", date(2027, 1, 1), "ENT", None)
    c = dd.get_customer("ACME")
    check("dynamo: customer expiry never goes backwards; email kept", c["current_expiry"] == "2027-12-07" and c["email"] == "a@x.com", c)
    deps8, _ = make_deps()
    deps8["store"] = dd
    out = run(checkout_event("evt_full", licensee="BETA"), deps8)
    check("dynamo: full purchase flow works on the Dynamo store", out["result"] == "issued" and dd.get_customer("BETA")["current_expiry"] == "2027-12-07", out)

    # --- purchases that need manual handling are recorded, and a failed alert makes Stripe retry
    deps9, _ = make_deps()
    bad = checkout_event("evt_manual", licensee="")
    out = run(bad, deps9)
    rec = deps9["store"].get_order("MANUAL#evt_manual")
    check("manual: the event is recorded as needs_manual", out["result"] == "needs_manual" and rec and rec["status"] == "needs_manual" and rec.get("reason"), (out, rec))
    deps9["alert"] = lambda subject, message: False  # the staff alert could not be delivered
    try:
        run(checkout_event("evt_manual2", licensee=""), deps9)
        raised = False
    except RuntimeError:
        raised = True
    check("manual: undeliverable alert raises so Stripe retries", raised and deps9["store"].get_order("MANUAL#evt_manual2") is not None)

    # --- a failure while saving the customer leaves the order pending, and the retry records the expiry
    deps10, _ = make_deps()
    real_upsert = deps10["store"].upsert_customer
    calls = {"n": 0}

    def flaky_upsert(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("temporary store failure")
        return real_upsert(*a, **k)

    deps10["store"].upsert_customer = flaky_upsert
    try:
        run(checkout_event("evt_flaky", licensee="GAMMA"), deps10)
    except RuntimeError:
        pass
    check("customer: order stays pending when the customer save fails", deps10["store"].get_order("evt_flaky")["status"] == "pending")
    out = run(checkout_event("evt_flaky", licensee="GAMMA"), deps10)
    cust = deps10["store"].get_customer("GAMMA")
    check("customer: retry issues the key and records the expiry", out["result"] == "issued" and cust and cust["current_expiry"] == out["expiry"] and len(deps10["mailer"].sent) == 1, (out, cust))

    # --- packaging safety: nothing secret can be uploaded with the function
    bad = [p.name for p in (ROOT / "licensing_service").rglob("*") if p.is_file() and (p.suffix in (".key", ".pem") or p.name.startswith(".env"))]
    check("no key or env files inside licensing_service/", not bad, bad)

    print(f"\n{len(FAILS)} failure(s)" if FAILS else "\nAll licensing service tests passed.")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
