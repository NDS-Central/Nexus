"""
The business flow for one Stripe event: parse, de-duplicate, choose expiry, sign, store, email.

Safe to retry at any point: an order is created once per Stripe event id and moves pending -> issued -> emailed.
If anything fails part-way, the next delivery of the same event resumes where it stopped and never issues a second
different key (the key is deterministic for the same licensee, edition and expiry).
"""
import logging
from datetime import date
from typing import Optional

import orders
from license_core import License, NEVER_EXPIRES, parse_key  # noqa: F401  (parse_key used for the safety check)

log = logging.getLogger("licensing")


def _needs_manual(evt: dict, reason: str, message: str, *, store, alert) -> dict:
    """
    A paid event we cannot fulfil automatically must never vanish: record it, then tell staff.
    If the alert cannot be delivered, raise so the webhook answers 500 and Stripe sends the event again.
    """
    event_id = evt.get("id")
    if event_id:
        store.create_order({  # separate id, so a corrected + resent event is still processed normally
            "event_id": f"MANUAL#{event_id}", "status": "needs_manual", "stripe_event_id": event_id,
            "event_type": evt.get("type"), "reason": reason[:500],
        })
    if alert("Licensing: purchase needs manual handling", message) is False:
        raise RuntimeError(f"Could not alert staff about event {event_id} that needs manual handling.")
    return {"result": "needs_manual", "reason": reason}


def handle_event(evt: dict, *, store, signer, mailer, alert, today: Optional[date] = None) -> dict:
    """Returns {"result": ...}. Raises on temporary failures so the caller answers 500 and Stripe retries."""
    try:
        req = orders.parse_event(evt)
    except orders.Ignore as e:
        return {"result": "ignored", "reason": str(e)}
    except orders.NeedsManual as e:
        return _needs_manual(
            evt, str(e),
            f"Stripe event {evt.get('id')} ({evt.get('type')}) could not be processed automatically.\n\nReason: {e}\n\n"
            "Open the payment in Stripe and issue the key with the Phase 1 runbook, or fix the metadata and resend the event.",
            store=store, alert=alert)

    order = store.get_order(req.event_id)
    if order is None:
        customer = store.get_customer(req.licensee)
        current = date.fromisoformat(customer["current_expiry"]) if customer and customer.get("current_expiry") else None
        try:
            expiry = orders.compute_expiry(req.term, req.paid_on, current)
        except orders.NeedsManual as e:
            return _needs_manual(evt, str(e), f"Stripe event {req.event_id} for {req.licensee} ({req.reference}): {e}",
                                 store=store, alert=alert)
        new_order = {
            "event_id": req.event_id, "status": "pending", "kind": req.kind, "licensee": req.licensee,
            "edition": req.edition, "term": req.term, "expiry": expiry.isoformat(), "email": req.email,
            "reference": req.reference, "amount_cents": req.amount_cents, "currency": req.currency,
            "paid_on": req.paid_on.isoformat(),
        }
        store.create_order(new_order)  # if a parallel delivery got there first, its order is the one we read next
        order = store.get_order(req.event_id)

    if order["status"] == "emailed":
        return {"result": "duplicate", "licensee": order["licensee"]}

    expiry = date.fromisoformat(order["expiry"])
    if order["status"] == "pending":
        key = signer.sign(order["licensee"], expiry, order["edition"])
        issued = parse_key(key, public_key_b64=signer.public_key_b64)  # never store or send a key that does not verify
        if (issued.licensee, issued.edition, issued.expires_on) != (order["licensee"], order["edition"], expiry):
            raise RuntimeError("Signed key does not match the order; refusing to send it.")
        # Customer record first: if this fails the order is still "pending", so the retry does it again.
        # (The other way round, a failure here left the order "issued" and the new expiry was never recorded.)
        store.upsert_customer(order["licensee"], expiry, order["edition"], order.get("email"))
        store.mark_issued(order["event_id"], key)
        order = store.get_order(order["event_id"])

    if order.get("email"):
        mailer.send_key(to=order["email"], licensee=order["licensee"], edition=order["edition"],
                        expiry=expiry, key=order["key"], renewal=(order.get("kind") == "renewal"))
        store.mark_emailed(order["event_id"])
        return {"result": "issued", "licensee": order["licensee"], "expiry": expiry.isoformat(), "emailed": True}

    alert("Licensing: key issued but there is no email address",
          f"Order {order['event_id']} for {order['licensee']} ({order.get('reference')}) has no customer email.\n"
          f"The key is stored on the order. Send it to the customer by hand:\n\n{order['key']}")
    store.mark_emailed(order["event_id"])
    return {"result": "issued", "licensee": order["licensee"], "expiry": expiry.isoformat(), "emailed": False}
