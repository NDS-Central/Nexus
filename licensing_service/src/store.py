"""
Order and customer storage.

MemoryStore is used by tests; DynamoStore is used in AWS (one table, partition key "pk"):
    ORDER#<stripe event id>   one item per payment event (the unique key is what makes webhook retries harmless)
    CUST#<LICENSEE>           the customer's current expiry, contact email and the Stripe customer id the code is bound to
No card or bank data is ever stored here (we never receive it).
"""
from datetime import date, datetime, timezone
from typing import Optional


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ExpiryConflict(Exception):
    """The customer's expiry is no longer the one this order was worked out from (a parallel payment moved it)."""


class MemoryStore:
    def __init__(self):
        self.orders = {}
        self.customers = {}

    def get_order(self, event_id):
        o = self.orders.get(event_id)
        return dict(o) if o else None

    def create_order(self, order) -> bool:
        """True if created, False if an order for this event already exists."""
        if order["event_id"] in self.orders:
            return False
        self.orders[order["event_id"]] = dict(order, created_at=_now())
        return True

    def mark_issued(self, event_id, key):
        self.orders[event_id].update(status="issued", key=key, issued_at=_now())

    def mark_emailed(self, event_id):
        self.orders[event_id].update(status="emailed", emailed_at=_now())

    def get_customer(self, licensee):
        c = self.customers.get(licensee)
        return dict(c) if c else None

    def rebase_order(self, event_id, expiry: date, base_expiry):
        self.orders[event_id].update(expiry=expiry.isoformat(), base_expiry=base_expiry)

    def upsert_customer(self, licensee, expiry: date, edition, email, stripe_customer=None, prior="any", event_id=None):
        cur = self.customers.get(licensee, {})
        if prior != "any" and cur.get("current_expiry") != prior and cur.get("last_event") != event_id:
            raise ExpiryConflict(licensee)
        newest = max(filter(None, [cur.get("current_expiry"), expiry.isoformat()]))
        self.customers[licensee] = dict(cur, licensee=licensee, current_expiry=newest, edition=edition, last_event=event_id or cur.get("last_event"),
                                        email=email or cur.get("email"),
                                        stripe_customer=cur.get("stripe_customer") or stripe_customer, updated_at=_now())


class DynamoStore:
    def __init__(self, table_name: str, table=None):
        if table is None:
            import boto3
            table = boto3.resource("dynamodb").Table(table_name)
        self.table = table

    @staticmethod
    def _clean(item):
        if not item:
            return None
        out = dict(item)
        for k, v in list(out.items()):
            if hasattr(v, "as_tuple"):  # Decimal -> int
                out[k] = int(v)
        return out

    def get_order(self, event_id):
        return self._clean(self.table.get_item(Key={"pk": f"ORDER#{event_id}"}, ConsistentRead=True).get("Item"))

    def create_order(self, order) -> bool:
        item = {k: v for k, v in dict(order, created_at=_now()).items() if v is not None}
        item["pk"] = f"ORDER#{order['event_id']}"
        try:
            self.table.put_item(Item=item, ConditionExpression="attribute_not_exists(pk)")
            return True
        except Exception as e:  # botocore.exceptions.ClientError (checked by code so botocore need not be imported here)
            if getattr(e, "response", {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def mark_issued(self, event_id, key):
        self.table.update_item(
            Key={"pk": f"ORDER#{event_id}"},
            UpdateExpression="SET #s = :s, #k = :k, issued_at = :t",
            ExpressionAttributeNames={"#s": "status", "#k": "key"},
            ExpressionAttributeValues={":s": "issued", ":k": key, ":t": _now()})

    def mark_emailed(self, event_id):
        self.table.update_item(
            Key={"pk": f"ORDER#{event_id}"},
            UpdateExpression="SET #s = :s, emailed_at = :t",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": "emailed", ":t": _now()})

    def get_customer(self, licensee):
        return self._clean(self.table.get_item(Key={"pk": f"CUST#{licensee}"}, ConsistentRead=True).get("Item"))

    def rebase_order(self, event_id, expiry: date, base_expiry):
        names, vals = "expiry = :e", {":e": expiry.isoformat()}
        if base_expiry:
            names += ", base_expiry = :b"
            vals[":b"] = base_expiry
        else:
            names += " REMOVE base_expiry"
        self.table.update_item(Key={"pk": f"ORDER#{event_id}"}, UpdateExpression="SET " + names, ExpressionAttributeValues=vals)

    def upsert_customer(self, licensee, expiry: date, edition, email, stripe_customer=None, prior="any", event_id=None):
        """
        One atomic update. The expiry only ever moves forward: two payment events for the same customer handled
        at the same moment can no longer overwrite each other's result (read-then-write could lose one).
        The Stripe customer id is written when the caller passes one; the caller (service.py) has already
        refused a purchase whose payer differs from the customer this code is bound to.
        """
        key = {"pk": f"CUST#{licensee}"}
        sets = ["licensee = :l", "edition = :ed", "updated_at = :t"]
        vals = {":l": licensee, ":ed": edition, ":t": _now()}
        if email:
            sets.append("email = :m")
            vals[":m"] = email
        if stripe_customer:
            sets.append("stripe_customer = :sc")
            vals[":sc"] = stripe_customer
        if prior != "any":
            # Only when the expiry is still the one this order was worked out from (or already this order's own,
            # for a retry): a parallel renewal that moved it first makes the caller recompute from the new date.
            cond = "(attribute_not_exists(current_expiry) OR last_event = :ev)" if prior is None \
                else "(current_expiry = :p OR last_event = :ev)"
            vals[":ev"] = event_id or ""
            if prior is not None:
                vals[":p"] = prior
            sets.append("last_event = :ev")
            try:
                self.table.update_item(
                    Key=key, UpdateExpression="SET " + ", ".join(sets + ["current_expiry = :e"]),
                    ConditionExpression=cond, ExpressionAttributeValues=dict(vals, **{":e": expiry.isoformat()}))
                return
            except Exception as e:
                if getattr(e, "response", {}).get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                    raise
                raise ExpiryConflict(licensee)
        try:
            self.table.update_item(
                Key=key,
                UpdateExpression="SET " + ", ".join(sets + ["current_expiry = :e"]),
                ConditionExpression="attribute_not_exists(current_expiry) OR current_expiry < :e",
                ExpressionAttributeValues=dict(vals, **{":e": expiry.isoformat()}))
        except Exception as e:
            if getattr(e, "response", {}).get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                raise
            # A later (or equal) expiry is already stored: keep it, refresh the other details.
            self.table.update_item(Key=key, UpdateExpression="SET " + ", ".join(sets), ExpressionAttributeValues=vals)
