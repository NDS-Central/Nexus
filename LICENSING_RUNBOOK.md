# NexusOrchestrator Licensing Runbook (Phase 1: manual issue)

Who this is for: staff who sell, renew and support NexusOrchestrator licenses.
How it works in one sentence: the customer pays through our payment provider's hosted page, we create a signed license key with one command, we email it, and the customer pastes it into their scheduler.

We never see or store card or bank details. The payment provider (for example Stripe) holds them.

---

## 1. Quick reference

| I need to... | Do this |
|---|---|
| Issue a 1-year Standard key | `python scripts/make_license_key.py --licensee ACME --expires 2027-12-31 --edition STD --verify` |
| Issue an Enterprise key | same, with `--edition ENT` |
| Issue a never-expires key | same, with `--expires never` |
| Check a key someone sent me | `python scripts/make_license_key.py --licensee ACME --expires 2027-12-31 --verify` (re-issuing gives the identical key, so compare) |
| Customer applies a key | Scheduler, **Vault & Access Control**, **License** card, **Apply / Replace key**, paste, **Apply** |

Run commands from the project folder on the **licensing PC** (see section 6), not on a customer server and not on helmsdev02.

---

## 2. Terms

- **Licensee code**: the customer's short code, 2 to 12 letters or digits, no spaces or dashes (example `ACME`). Pick it once per customer and always reuse it.
- **Edition**: `STD` (Standard) or `ENT` (Enterprise).
- **Expiry date**: the last day the license is valid, in `YYYY-MM-DD` form. `never` means a perpetual license.
- **Key**: text like `NXO1-ACME-20271231-ENT-6FMKSX-...`. The licensee, date and edition are readable in it and cannot be changed without breaking it.

What happens at expiry (this is built in):
1. 30 days before: a yellow banner appears for the customer's admins.
2. After expiry: 14 days of grace. Jobs keep running, with a red banner.
3. After the grace period: if enforcement is switched on for that install, scheduled runs stop until a valid key is applied. Manual runs still work.

---

## 3. Selling: set up once

1. In the payment provider's dashboard, create one **product** per edition (Standard yearly, Enterprise yearly, and any perpetual).
2. Create a **payment link** for each product. Add a required custom field named **Licensee code** so we know which code to use. For companies that pay by purchase order, send an **invoice** from the same dashboard instead.
3. Keep the payment links on our price sheet or sales page. Customers use these links, or sales sends them.

---

## 4. Each sale or renewal (about 5 minutes)

1. **Payment arrives.** The provider emails us, and the payment shows in the dashboard. Do not issue a key until the payment is shown as **paid** (not just started).
2. **Note the details** from the payment: customer name, licensee code, edition, amount, payment reference.
3. **Choose the expiry date:**
   - New customer: one year after today, minus one day. Example: paid 2026-12-08, expires **2027-12-07**.
   - Renewal: one year after the **old expiry date** (not after today), so early renewals don't lose days. Example: old expiry 2027-12-07, new expiry **2028-12-07**.
   - Look up the current expiry in the order log (section 5), or ask the customer to read it from their License card.
4. **Create the key:**
   ```
   python scripts/make_license_key.py --licensee ACME --expires 2027-12-07 --edition ENT --verify
   ```
   The key prints on screen. The line `Verified: ACME / Enterprise / valid through 2027-12-07` must also appear. If it doesn't, stop and see section 7.
5. **Email the key** to the customer's admin contact. Use the template in section 8. Paste the key as plain text, on one line if possible.
6. **Record it** in the order log (section 5).
7. **Customer applies it** (steps in section 8). Ask them to reply with a screenshot of the License card, or confirm the expiry date shown.

---

## 5. Order log (keep a simple sheet)

One row per key issued. Columns: date issued, customer, licensee code, edition, expiry date, payment reference, issued by, key (paste it).

This sheet is how we answer "when does ACME expire?" and how we re-send a lost key. Keys are not secret in the way passwords are, but share the sheet only with staff who handle licensing. A lost key can always be recreated with the same command and the same values.

---

## 6. The signing key (most important)

- Keys are made with a private signing file named `license_private.key`. Only the licensing PC has it.
- **Never** copy it to a customer server, helmsdev02, email, chat, or source control. It is intentionally excluded from deploys and git.
- **Protect the file with a passphrase:** `python scripts/make_license_key.py --protect-key` (run once; it asks for a new passphrase and rewrites the file encrypted). After that, issuing a key asks for the passphrase. Keep the passphrase in the password manager, in a different entry from the key file backup.
- **Back it up** in the company password manager or secrets vault, in at least two places, and make sure two named people can reach it. If it is lost, no new keys can be issued that existing installs accept, and every customer would need a new build.
- If it might have been exposed, tell the product owner **immediately**. The fix is a new key pair plus a new build and new keys for every customer.
- Only staff who issue keys should have the licensing PC folder.

---

## 7. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `--verify` line missing or script errors | Check the licensee (2 to 12 letters/digits), the date format `YYYY-MM-DD`, and that `license_private.key` is in the project folder. |
| Asked for a passphrase, or "wrong passphrase" | The key file is protected (section 6). Type the passphrase from the password manager. For unattended use, `--passphrase-env NAME` reads it from an environment variable |
| "Private key not found" | You are not on the licensing PC, or the file was moved. Do not make a new one. Restore it from the backup. |
| Customer: "block N has a typo" | The key was mistyped or an email program changed it. Re-send it as plain text, or as a text file attachment. |
| Customer: "not genuine, or the licensee, date or edition was changed" | The key was edited, truncated, or belongs to a different build. Re-issue with the same command and compare with what they pasted. |
| Customer: "incomplete or has extra text" | The key was cut off or has extra text pasted with it. Copy the whole key, from `NXO1-` to the last block. |
| Applied, but still shows expired | Ask them to refresh the page. The status refreshes within about a minute. |
| Customer paid but wants a different edition | Issue a new key for the correct edition. They paste it over the old one. |

---

## 8. Email template to customers

Subject: Your NexusOrchestrator license key

> Hello,
>
> Thank you for your purchase. Your license key is below.
>
> `NXO1-... (paste key here)`
>
> It is licensed to ACME, Enterprise edition, valid through 2027-12-07.
>
> To apply it:
> 1. Sign in to NexusOrchestrator as an administrator.
> 2. Open **Vault & Access Control** and find the **License** card.
> 3. Click **Apply / Replace key**, paste the key, and click **Apply**.
> 4. The card should now show your licensee, edition and expiry date. Please reply with that date so we can confirm.
>
> If you see an error message, reply with the message and we will help. You will get a banner reminder 30 days before the license expires.

---

## 9. Later (not part of Phase 1)

When volume grows, a small signing service can issue and deliver keys automatically after payment, and the scheduler can fetch renewals itself. Until then this runbook is the whole process.
