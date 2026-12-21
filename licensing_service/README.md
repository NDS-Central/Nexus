# Licensing service (Phase 2a)

Vendor-side only. Never ship this folder to a customer (it is excluded from the deploy packages).

What it does: Stripe tells it a payment succeeded, it works out the edition and expiry, signs a license key, stores the order, and emails the key to the customer. Design: `../LICENSING_PHASE2_DESIGN.md`. Manual fallback: `../LICENSING_RUNBOOK.md`.

## Files

| File | Purpose |
|---|---|
| `src/handler.py` | AWS Lambda entry point: `POST /webhook/stripe`, `GET /health` |
| `src/stripe_verify.py` | Checks Stripe's webhook signature (no Stripe library needed) |
| `src/orders.py` | Reads a Stripe event; chooses the expiry date |
| `src/service.py` | The flow: parse, de-duplicate, sign, store, email. Safe to retry |
| `src/store.py` | DynamoDB storage (and an in-memory twin used by tests) |
| `src/adapters.py` | Signing (AWS KMS, or Secrets Manager), SES, SNS wrappers |
| `src/license_core.py` | Imports `app/license.py` (single source of the key code and public key). When packaging the Lambda outside the repo layout, copy `app/license.py` to `src/_license_impl.py` in the build folder; it is used only if the repo file is absent |
| `template.yaml` | AWS SAM template: API, function, table, alarms |

Test without AWS or Stripe: `python test_licensing_service.py` from the project folder.

## What Stripe must send

On every Payment Link / Checkout (and, for subscriptions, on the subscription too) set this metadata:

| Key | Value |
|---|---|
| `licensee` | customer short code, 2 to 12 letters/digits (or collect it in a required custom field with the key `licensee`) |
| `edition` | `STD` or `ENT` |
| `term` | `1y` (or `2y`, ...) or `perpetual` |

Events to enable on the webhook: `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `invoice.paid`.

Anything missing or invalid is never guessed: staff get an alert and issue the key by hand.

Checks made before a key is signed (each failure goes to staff, no key is issued):

| Check | Detail |
|---|---|
| Live mode | An event whose `livemode` is not true is refused, even with a valid signature. Only a separate test stack sets `AllowTestModeEvents=true` |
| Licensee belongs to the payer | The first paid order ties a licensee to its Stripe customer. A later payment for that licensee from a different Stripe customer is not issued. A licensee typed by the buyer in a custom field is accepted only for a new licensee or the same Stripe customer |
| Price (optional) | With `PriceTableJson` set, for example `{"STD:1y": 60000, "ENT:1y": 120000}` (smallest currency unit), the amount paid must be the price of the edition and term |
| Edition | A payment for a lower edition than the customer holds is not applied automatically |

## Deploy checklist (needs an AWS account; run by whoever owns the account)

1. **Verify the sender in SES** (domain or address, e.g. `licensing@yourcompany.com`). A new SES account starts in sandbox mode; request production access so it can email customers.
2. **Choose where the signing key lives.**
   * **Preferred: AWS KMS** (`SigningKmsKeyArn`). An asymmetric key, key spec `ECC_NIST_EDWARDS25519`, usage sign/verify. The key cannot be read or exported; the function may only ask KMS to sign, and every signature is in CloudTrail. The scheduler must hold the matching public key, so either import the existing private key into the KMS key when creating it (if your region and account allow importing this key type), or create the key in KMS and ship its public key in a scheduler release (old keys keep working only while the old public key is also trusted). Check that your region offers this key spec before choosing this option. Not exercised against a real account yet.
   * **Fallback: Secrets Manager** (`SigningSecretArn`). The secret holds the PEM from `license_private.key`, or JSON `{"pem": "...", "passphrase": "..."}` when the file is passphrase-protected (`python scripts/make_license_key.py --protect-key`). Encrypt the secret with a dedicated customer-managed KMS key, add a resource policy that allows only the function's role, and alert on `GetSecretValue` in CloudTrail. Anyone who can read this secret can issue licenses offline for ever. Store it from the licensing PC and do not paste the key anywhere else.
3. **Store the Stripe webhook secret** (created in step 6 after the first deploy, then update this secret). For the first deploy create the secret with a placeholder.
4. `cd licensing_service && sam build && sam deploy --guided` (give the parameters from `template.yaml`; confirm the alert-email subscription from the email AWS sends).
5. Optional: put a custom domain (for example `licensing.yourcompany.com`) in front of the API with API Gateway custom domains and an ACM certificate.
6. In Stripe (test mode first): Developers, Webhooks, add the `WebhookUrl` output, select the three events above, copy the signing secret into the Secrets Manager secret from step 3.
7. **Test mode end to end, in a separate test stack** deployed with `AllowTestModeEvents=true`, its own Stripe test webhook secret and its own signing key (so a test key is never accepted by a customer build). The production stack refuses test-mode events: pay a test Payment Link with Stripe's test card; check the key email arrives, the License card accepts it, a second delivery of the same event does nothing, and a payment with missing metadata raises an alert.
8. Only then deploy the production stack (`AllowTestModeEvents=false`) with live keys and a live webhook endpoint. Never put a Stripe test webhook secret in the production secret.

## Operating it

| Situation | What to do |
|---|---|
| Alert: "needs manual handling" | Open the payment in Stripe, fix the metadata and resend the event, or issue the key with the Phase 1 runbook |
| Alert: "failed to process" | Stripe retries by itself for days. If it persists, check CloudWatch logs for the function; use Phase 1 meanwhile |
| Alert: "TEST-MODE Stripe event was refused" | A test webhook secret or endpoint points at the production stack. Remove it |
| Alert: licensee belongs to another Stripe customer, or the amount is not the configured price | Check the payment in Stripe. Issue by hand with the Phase 1 runbook only after confirming who paid and for what |
| Alert: key issued but no email address | The alert does not contain the key. Read it from the order record (below) and send it to the customer |
| Who called the webhook | API access log group `ApiAccessLogGroup` (source IP, status, time). The API is rate-limited; a burst above the limit gets HTTP 429 and Stripe retries |
| Customer lost their key | Look up the order (DynamoDB item `ORDER#<event id>` has the key), or re-run the Phase 1 command with the same values |
| Rotate the Stripe webhook secret | Put old and new secrets comma-separated in the secret, switch Stripe, then remove the old one |
| Rotate or lose the signing key | See the runbook, section 6. A new key pair means a new public key in a scheduler release |

## Known limits of step 2a

* Customers still receive the key by email and paste it. Automatic claim from the scheduler comes in step 2b.
* No reminder emails or staff digest yet (step 2c).
* Two payments for the same customer arriving within the same second could both compute the expiry from the same starting point. This is unlikely and, if it happens, staff see two orders for one licensee and can reissue the later one.
