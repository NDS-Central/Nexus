# Licensing Phase 2: Automatic Key Issue and Delivery (design)

Status: proposal, nothing built yet. Builds on Phase 1 (`LICENSING_RUNBOOK.md`) and the existing license code (`app/license.py`, `scripts/make_license_key.py`).

## 1. Goal

A customer pays, and the correct license key is created and delivered without staff touching it. Staff only handle exceptions. We never see or store card or bank details.

Non-goals: handling card data ourselves, per-seat or usage metering, revoking keys already issued (offline keys cannot be recalled; see section 8).

## 2. Design principles

1. **The private signing key never leaves the vendor side.** The scheduler only holds the public key.
2. **Phase 1 stays as the fallback.** If the service is down, staff run the same command by hand and issue the same kind of key.
3. **The scheduler never trusts the service blindly.** Every key is verified locally with the embedded public key before it is stored. The service cannot push anything that fails verification.
4. **Nothing breaks offline.** Customers with locked-down servers still paste a key by hand.
5. **Little to maintain.** Serverless, one small code base, no servers to patch, one dashboard for payments and one for logs.

## 3. Components

```
 Customer's scheduler            Payment provider (Stripe)         Licensing service (vendor side)
 --------------------            -------------------------         -------------------------------
 [Buy / Renew] button  ------->  Hosted checkout page
 opens browser                   customer pays (card/ACH)
                                         |
                                         | signed webhook "payment succeeded"
                                         v
                                                                   1. verify webhook signature
                                                                   2. skip if event already processed
                                                                   3. map product -> edition,
                                                                      licensee from checkout field
                                                                   4. choose expiry (new / renewal)
                                                                   5. sign key (private key here only)
                                                                   6. save order, email the key
 [Check for license] <------------------------------------------   7. claim endpoint returns the key
 verifies key locally, applies it
```

**3.1 Licensing service** (new, vendor side, one small serverless app)
- Runs as functions behind an HTTPS endpoint (AWS Lambda + API Gateway, or Google Cloud Run). Pick the cloud your company already operates; the design is the same on both.
- Three endpoints:
  - `POST /webhook/stripe`: receives payment events.
  - `POST /v1/claim`: a scheduler asks "is there a newer key for me?".
  - `GET /buy`: redirects to the right Stripe checkout page for a licensee and edition (optional; payment links can be used directly at first).
- Reuses `app/license.py` for key creation, so the service and the manual tool can never disagree about the key format.

**3.2 Data store** (a small managed table, for example DynamoDB or Firestore)
- `customers`: licensee code, contact email, hash of the claim token, created date.
- `orders`: payment event id (unique), licensee, edition, expiry, key, issued date, status.
- An audit trail of every key issued and every claim.

**3.3 Secrets**
- Signing key: kept in the cloud's managed secret store (AWS Secrets Manager / Google Secret Manager). Only the signing function can read it. See section 7 for the option of a hardware-backed key manager.
- Stripe webhook signing secret and API key: same store.

**3.4 Changes in the scheduler** (small)
- License card gets **Buy / Renew** (opens the vendor's page in the browser, prefilled with licensee and edition) and **Check for new key** (calls the claim endpoint).
- One setting: the licensing service URL. One Vault item: that customer's claim token.
- A weekly background check when the URL is set, and extra checks while the license is expiring. The key is verified locally and applied only if valid and expiring later than the current one. Existing paste-a-key remains.
- If the server cannot reach the internet, nothing changes; the card shows how to paste a key.

## 4. Flows

**4.1 New customer**
1. Staff create the customer record (licensee code, contact email) in the service's admin tool, or the first payment creates it from the checkout fields. A claim token is generated and emailed with the first key.
2. Customer pays on the hosted page.
3. Webhook arrives, key is created, emailed to the contact, and stored as claimable.
4. The customer pastes it (or uses the claim token in **Check for new key**).

**4.2 Renewal**
- Yearly Stripe subscription. Each paid invoice triggers a webhook, and the service issues a key whose expiry is **old expiry + 1 year** (never earlier than the current expiry).
- The scheduler's weekly check picks it up automatically. The customer's admin also gets the key by email.
- For customers who pay by invoice or purchase order, the same flow runs when the invoice shows as paid.

**4.3 Reminders**
- The service emails the customer contact 45 and 14 days before expiry if no newer key exists. (The scheduler already shows its own banner at 30 days.)

**4.4 Failures**
- Payment webhook fails or the service is down: Stripe retries for days. If the issue lasts, staff use Phase 1 and the order is later marked as handled.
- Key sent but not applied: the claim endpoint keeps returning it.

## 5. Security

- **Webhook authenticity:** verify Stripe's signature on every call. Anything unsigned is rejected.
- **No double issue:** payment event ids are unique, so a replayed webhook does nothing new.
- **Claim endpoint:** requires the customer's claim token (stored hashed), is rate-limited, and returns only that customer's keys. Tokens can be reset by staff.
- **Least privilege:** the signing function can read the signing key and write orders. Nothing else can read the key.
- **Monitoring:** alert staff on any signing failure, on more than a normal number of keys per day, and on repeated bad claim attempts.
- **Card data:** none enters our system; checkout is Stripe-hosted.
- **Scheduler side:** a key delivered by the service is checked with the same signature check as a pasted key.

## 6. What staff do day to day

| Task | How |
|---|---|
| Normal sale or renewal | Nothing. A daily email digest lists keys issued. |
| Customer lost their key | Look up the order in the admin view, or run the Phase 1 command again (same values give the same key). |
| Contact email changed | Edit the customer record. |
| Reset a claim token | Admin tool. |
| Refund | Handled in Stripe. See section 8 about what a refund does to a key. |
| Service alert fires | Follow the Phase 1 runbook until fixed. |

The admin view can be as small as a command-line tool at first. A web page can come later.

## 7. Key custody options

1. **Managed secret store (recommended to start).** Uses the existing private key, so the public key inside every shipped scheduler stays valid. The key is exposed only to the signing function.
2. **Hardware-backed key manager (AWS KMS or Google Cloud KMS).** The key can sign but never be read out, which is stronger. It means generating a new key pair, so a new public key must ship in a scheduler release. To avoid a flag day, the scheduler would be changed to trust a list of public keys and the key format would carry a key id. I have not confirmed current Ed25519 support or import options in each cloud's KMS; check before choosing this.
   Status: the service in `licensing_service/` supports both. Set `SigningKmsKeyArn` for option 2, or `SigningSecretArn` for option 1 (see its README for the protections option 1 needs). Option 2 has not been run against a real account.
3. In every case, keep an offline backup of the signing material under the same two-person rule as in the runbook.

## 8. Known limits and decisions

- **Keys cannot be revoked offline.** A key stays valid until its expiry date. After a refund or cancellation, the practical control is simply not issuing the next renewal. If you need faster control, issue shorter terms (for example quarterly), at the cost of more renewals.
- **Licensee code is chosen by the buyer at checkout** unless sales sends a prefilled link. Prefilled links avoid typos and duplicate customers; prefer them.
- **Tax and invoicing** come from the payment provider's tax and invoice settings. Confirm those with finance before launch.
- **One signing service for all editions.** Edition comes from the product bought, so no code change is needed to add a new price.
- **Marketplace listings (AWS, Google)** are separate. They would need their own entitlement integration and are out of scope here.

## 9. Build plan

| Step | What | Result |
|---|---|---|
| 2a | Webhook, signing, order table, email delivery. No scheduler changes. | Payment leads to key emailed within a minute. Staff stop running the command. |
| 2b | Claim endpoint, Check for new key and weekly check in the scheduler, claim tokens. | Renewals apply themselves for connected customers. |
| 2c | Buy / Renew button, reminder emails, daily digest, admin tool. | Full self-service. |
| 2d | Optional: hardware-backed signing key with multi-key trust. | Stronger key protection. |

Rough effort: 2a about 2 to 3 days including tests in Stripe's test mode; 2b about 2 days (service and scheduler); 2c about 2 days; 2d about 2 to 3 days. Ongoing cost should be small (serverless, one table, one email service) plus the payment provider's fees.

Testing: Stripe test mode end to end; automated tests that replay sample webhooks (valid, tampered, duplicate); the existing license tests; and a rehearsal where the service is switched off and the Phase 1 fallback is used.

## 10. Decisions needed before building

1. Which cloud hosts the service (AWS, Google, or whichever your company already runs and monitors)?
2. Which payment provider? (This design assumes Stripe; others work the same way.)
3. Key custody: start with option 1 in section 7, or go straight to option 2?
4. Renewals: yearly subscription with automatic charge, or invoice each year?
5. Who owns the service in production (who gets the alerts)?
6. Do any customers need a fully offline process? If so, Phase 1 stays as their only path.
