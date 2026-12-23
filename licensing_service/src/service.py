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
from store import ExpiryConflict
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


_EDITION_RANK = {"STD": 1, "ENT": 2}


def _binding_problem(req, customer: Optional[dict]) -> Optional[str]:
    """
    Why this purchase must not be applied to the customer record its licensee code names, or None.

    A licensee code identifies a customer. The first purchase binds the code to the Stripe customer that paid;
    after that only the same Stripe customer may extend it. Without this, a buyer who typed someone else's code
    got a key stacked on that customer's remaining term and replaced their edition and contact e-mail.
    """
    if not customer:
        return None
    bound = customer.get("stripe_customer")
    if bound:
        if req.stripe_customer != bound:
            return (f"The licensee code {req.licensee} belongs to Stripe customer {bound}, but this payment came from "
                    f"{req.stripe_customer or 'a guest checkout (no Stripe customer)'}.")
        return None
    # An older record with no binding yet: a code set by staff on the payment link is trusted and binds now;
    # a code the buyer typed is not enough to take over an existing customer.
    if req.licensee_source == "custom_field":
        return (f"The buyer typed the licensee code {req.licensee}, which already belongs to an existing customer "
                "that is not yet bound to a Stripe customer. Confirm it is the same customer.")
    return None


def _price_problem(req, price_table: Optional[dict]) -> Optional[str]:
    """Optional check that the amount paid is the price of the edition and term asked for."""
    if not price_table:
        return None
    expected = price_table.get(f"{req.edition}:{req.term}")
    if expected is None:
        return f"No price is configured for {req.edition} / {req.term}."
    expected_currency = str(price_table.get("currency", "usd")).lower()
    if (req.currency or "").lower() != expected_currency:
        return f"The payment is in {req.currency or 'an unknown currency'}, the configured prices are in {expected_currency.upper()}."
    if req.amount_cents is None or int(req.amount_cents) != int(expected):
        return (f"The amount paid ({req.amount_cents} {req.currency or ''}) is not the configured price for "
                f"{req.edition} / {req.term} ({expected}).")
    return None


def _record_customer(store, order: dict, expiry: date) -> date:
    """Writes the order's expiry to the customer; returns the expiry that was recorded (it moves when a parallel payment got there first)."""
    for _ in range(5):
        base = order.get("base_expiry") if "base_expiry" in order else "any"   # orders from before this field keep the old rule
        try:
            store.upsert_customer(order["licensee"], expiry, order["edition"], order.get("email"),
                                  stripe_customer=order.get("stripe_customer"), prior=base,
                                  event_id=order["event_id"])
            return expiry
        except ExpiryConflict:
            customer = store.get_customer(order["licensee"]) or {}
            current = date.fromisoformat(customer["current_expiry"]) if customer.get("current_expiry") else None
            expiry = orders.compute_expiry(order["term"], date.fromisoformat(order["paid_on"]), current)
            store.rebase_order(order["event_id"], expiry, current.isoformat() if current else None)
            order = store.get_order(order["event_id"])
    raise RuntimeError(f"Could not record the renewal for {order['licensee']}: the customer record kept changing. It will be retried.")


def handle_event(evt: dict, *, store, signer, mailer, alert, today: Optional[date] = None,
                 allow_test_events: bool = False, price_table: Optional[dict] = None) -> dict:
    """Returns {"result": ...}. Raises on temporary failures so the caller answers 500 and Stripe retries."""
    # Stripe marks every event with the mode it was made in. A test-mode payment is not money: it must never
    # produce a real, signed license key, even when a test webhook secret has been left in the secret store.
    if evt.get("livemode") is not True and not allow_test_events:
        log.warning("Refused test-mode event %s (%s)", evt.get("id"), evt.get("type"))
        alert("Licensing: a TEST-MODE Stripe event was refused",
              f"Event {evt.get('id')} ({evt.get('type')}) carried a valid signature but is not a live-mode event, so no "
              "key was issued. If a Stripe TEST webhook secret is stored in the production secret, remove it.")
        return {"result": "ignored", "reason": "test-mode event (livemode is not true)"}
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
        problem = _binding_problem(req, customer) or _price_problem(req, price_table)
        if not problem and customer and current is not None and current >= req.paid_on \
                and _EDITION_RANK.get(req.edition, 0) < _EDITION_RANK.get(customer.get("edition"), 0):
            # A lower edition while the higher one is still valid would silently downgrade the customer's record.
            problem = (f"{req.licensee} holds a valid {customer.get('edition')} license until {customer['current_expiry']}; "
                       f"this purchase is for the lower edition {req.edition}.")
        if problem:
            return _needs_manual(
                evt, problem,
                f"Stripe event {req.event_id} for {req.licensee} ({req.reference}) was not applied automatically.\n\n"
                f"Reason: {problem}\n\nNothing was changed on the customer record and no key was issued. Check the payment "
                "in Stripe, then issue the key with the Phase 1 runbook or refund the payment.",
                store=store, alert=alert)
        try:
            expiry = orders.compute_expiry(req.term, req.paid_on, current)
        except orders.NeedsManual as e:
            return _needs_manual(evt, str(e), f"Stripe event {req.event_id} for {req.licensee} ({req.reference}): {e}",
                                 store=store, alert=alert)
        new_order = {
            "event_id": req.event_id, "status": "pending", "kind": req.kind, "licensee": req.licensee,
            "edition": req.edition, "term": req.term, "expiry": expiry.isoformat(), "email": req.email,
            "reference": req.reference, "amount_cents": req.amount_cents, "currency": req.currency,
            "paid_on": req.paid_on.isoformat(), "stripe_customer": req.stripe_customer,
            "base_expiry": current.isoformat() if current else None,
        }
        store.create_order(new_order)  # if a parallel delivery got there first, its order is the one we read next
        order = store.get_order(req.event_id)

    if order["status"] == "emailed":
        return {"result": "duplicate", "licensee": order["licensee"]}

    expiry = date.fromisoformat(order["expiry"])
    if order["status"] == "pending":
        # Customer record first: if this fails the order is still "pending", so the retry does it again.
        # (The other way round, a failure here left the order "issued" and the new expiry was never recorded.)
        # It is also what makes parallel renewals stack: the write only succeeds from the expiry the order was
        # worked out from; otherwise the order is moved onto the new expiry and the key is signed for that date.
        expiry = _record_customer(store, order, expiry)
        order = store.get_order(order["event_id"])
        key = signer.sign(order["licensee"], expiry, order["edition"])
        issued = parse_key(key, public_key_b64=signer.public_key_b64)  # never store or send a key that does not verify
        if (issued.licensee, issued.edition, issued.expires_on) != (order["licensee"], order["edition"], expiry):
            raise RuntimeError("Signed key does not match the order; refusing to send it.")
        store.mark_issued(order["event_id"], key)
        order = store.get_order(order["event_id"])

    if order.get("email"):
        mailer.send_key(to=order["email"], licensee=order["licensee"], edition=order["edition"],
                        expiry=expiry, key=order["key"], renewal=(order.get("kind") == "renewal"))
        store.mark_emailed(order["event_id"])
        return {"result": "issued", "licensee": order["licensee"], "expiry": expiry.isoformat(), "emailed": True}

    # No address to send to: staff must deliver the key. The key itself is NOT put in the alert (alert mail
    # goes to a shared mailbox and through SNS); it is on the order record, which staff read with their own
    # AWS access. If the alert cannot be delivered the order stays "issued", the webhook answers 500 and
    # Stripe sends the event again, so a paid order is never closed without anybody having been told.
    delivered = alert(
        "Licensing: key issued but there is no email address",
        f"Order {order['event_id']} for {order['licensee']} ({order.get('reference')}) has no customer email.\n"
        f"The key is stored on the order (DynamoDB item ORDER#{order['event_id']}, attribute 'key'). "
        "Read it there and send it to the customer by hand.")
    if delivered is False:
        raise RuntimeError(f"Could not alert staff that order {order['event_id']} has no email address; it will be retried.")
    store.mark_emailed(order["event_id"])
    return {"result": "issued", "licensee": order["licensee"], "expiry": expiry.isoformat(), "emailed": False}
