"""
Turns a Stripe event into an order request, and decides the license expiry date.

What we require on the Stripe side (so we never have to guess an edition or a customer):
  * Metadata on the checkout (set it on the Payment Link / Checkout Session; for subscriptions also on the subscription):
        licensee = the customer's short code (2-12 letters/digits). May alternatively come from a required
                   custom field whose key is "licensee"; a code the BUYER typed is only trusted for a new
                   customer, or for the Stripe customer that code is already bound to (see service.py).
        edition  = STD or ENT
        term     = 1y (any whole number of years, e.g. 2y) or perpetual
Anything missing or invalid is NOT guessed: the event is reported to staff as "needs manual handling".
"""
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from license_core import EDITIONS, NEVER_EXPIRES

LICENSEE_RE = re.compile(r"[A-Z0-9]{2,12}")


class Ignore(Exception):
    """Not an event we act on (not an error)."""


class NeedsManual(Exception):
    """A real purchase we cannot turn into a key automatically. Staff must look at it."""


@dataclass(frozen=True)
class OrderRequest:
    event_id: str
    kind: str                 # "purchase" (first payment) or "renewal" (subscription cycle)
    licensee: str
    edition: str
    term: str                 # "Ny" or "perpetual"
    email: Optional[str]
    paid_on: date
    amount_cents: Optional[int]
    currency: Optional[str]
    reference: str            # Stripe object id (session or invoice), for staff to look up
    stripe_customer: Optional[str] = None   # Stripe customer id (cus_...) that paid; None for a guest checkout
    licensee_source: str = "metadata"       # "metadata" (set by staff on the link) or "custom_field" (typed by the buyer)


def _date_from_epoch(value) -> date:
    return datetime.fromtimestamp(int(value), tz=timezone.utc).date()


def _meta(*sources) -> dict:
    merged: dict = {}
    for s in sources:
        if isinstance(s, dict):
            for k, v in s.items():
                if v not in (None, "") and k not in merged:
                    merged[k] = v
    return merged


def _customer_id(raw) -> Optional[str]:
    """Stripe sends the customer as an id string, or as an expanded object with an id."""
    if isinstance(raw, dict):
        raw = raw.get("id")
    raw = str(raw or "").strip()
    return raw or None


def _clean_licensee(raw) -> str:
    lic = str(raw or "").strip().upper()
    if not LICENSEE_RE.fullmatch(lic):
        raise NeedsManual(f"The licensee code {raw!r} is missing or not 2-12 letters/digits.")
    return lic


def _clean_edition(raw) -> str:
    ed = str(raw or "").strip().upper()
    if ed not in EDITIONS:
        raise NeedsManual(f"The edition {raw!r} is missing or not one of {sorted(EDITIONS)}.")
    return ed


def _clean_term(raw) -> str:
    t = str(raw or "").strip().lower()
    if t == "perpetual":
        return t
    m = re.fullmatch(r"(\d{1,2})y", t)
    if m and 1 <= int(m.group(1)) <= 10:
        return t
    raise NeedsManual(f"The term {raw!r} is missing or not like '1y' or 'perpetual'.")


def parse_event(evt: dict) -> OrderRequest:
    """Raises Ignore for events we do not act on, NeedsManual for purchases we cannot process unattended."""
    etype = evt.get("type", "")
    event_id = evt.get("id")
    obj = (evt.get("data") or {}).get("object") or {}
    if not event_id:
        raise Ignore("Event has no id.")

    if etype in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
        if obj.get("mode") == "setup":
            raise Ignore("Setup-only checkout.")
        if obj.get("payment_status") != "paid":
            raise Ignore("Checkout is not paid yet (a later async_payment_succeeded event will follow).")
        fields = {f.get("key"): ((f.get("text") or {}).get("value")) for f in (obj.get("custom_fields") or []) if isinstance(f, dict)}
        staff_meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        meta = _meta(staff_meta, {"licensee": fields.get("licensee")})
        source = "metadata" if staff_meta.get("licensee") not in (None, "") else "custom_field"
        details = obj.get("customer_details") or {}
        return OrderRequest(
            event_id=event_id, kind="purchase",
            licensee=_clean_licensee(meta.get("licensee")),
            edition=_clean_edition(meta.get("edition")),
            term=_clean_term(meta.get("term")),
            email=details.get("email") or obj.get("customer_email"),
            paid_on=_date_from_epoch(obj.get("created") or evt.get("created")),
            amount_cents=obj.get("amount_total"), currency=obj.get("currency"),
            reference=str(obj.get("id", "")),
            stripe_customer=_customer_id(obj.get("customer")), licensee_source=source,
        )

    if etype == "invoice.paid":
        if obj.get("billing_reason") != "subscription_cycle":
            raise Ignore("Not a subscription renewal (the first payment is handled by the checkout event).")
        line_meta = {}
        lines = ((obj.get("lines") or {}).get("data")) or []
        if lines and isinstance(lines[0], dict):
            line_meta = lines[0].get("metadata") or {}
        meta = _meta((obj.get("subscription_details") or {}).get("metadata"), line_meta, obj.get("metadata"))
        paid_at = (obj.get("status_transitions") or {}).get("paid_at") or obj.get("created") or evt.get("created")
        return OrderRequest(
            event_id=event_id, kind="renewal",
            licensee=_clean_licensee(meta.get("licensee")),
            edition=_clean_edition(meta.get("edition")),
            term=_clean_term(meta.get("term")),
            email=obj.get("customer_email"),
            paid_on=_date_from_epoch(paid_at),
            amount_cents=obj.get("amount_paid"), currency=obj.get("currency"),
            reference=str(obj.get("id", "")),
            stripe_customer=_customer_id(obj.get("customer")), licensee_source="metadata",
        )

    raise Ignore(f"Event type {etype!r} is not used.")


def add_years(d: date, years: int) -> date:
    try:
        return d.replace(year=d.year + years)
    except ValueError:  # Feb 29 -> Feb 28 in a non-leap year
        return d.replace(year=d.year + years, day=28)


def compute_expiry(term: str, paid_on: date, current_expiry: Optional[date]) -> date:
    """
    New or lapsed customer : paid date + term - 1 day        (paid 2026-12-08, 1y  -> 2027-12-07)
    Renewal while valid    : old expiry + term               (old 2027-12-07, 1y  -> 2028-12-07)
    Perpetual              : the reserved never-expires date
    """
    if term == "perpetual":
        return NEVER_EXPIRES
    if current_expiry == NEVER_EXPIRES:
        raise NeedsManual("This customer already has a perpetual license; a term purchase needs a human decision (refund or duplicate?).")
    years = int(term[:-1])
    if current_expiry is not None and current_expiry >= paid_on:
        return add_years(current_expiry, years)
    return add_years(paid_on, years) - timedelta(days=1)
