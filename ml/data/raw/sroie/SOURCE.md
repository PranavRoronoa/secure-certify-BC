dataset_name: sroie
license: UNSTATED_PENDING_PORTAL_TERMS
source_url: https://rrc.cvc.uab.es/?ch=13&com=downloads
retrieved_at: NOT_RETRIEVED
status: PENDING
document_type: receipt
paper: https://arxiv.org/pdf/2103.10213
paper_venue: ICDAR 2019 Robust Reading Challenge — Scanned Receipts OCR and Information Extraction
blocker: requires a registered account on the ICDAR Robust Reading Competition portal

---

# SROIE (ICDAR 2019) — PENDING

**Not downloaded. Registration required, and registering is not mine to do.**

## Why it is pending

The official files are distributed through the ICDAR Robust Reading
Competition portal, and downloads require a registered RRC portal account.
Creating an account would mean acting as the user and accepting terms on their
behalf — exactly the kind of access restriction this phase was told not to
bypass.

Third-party GitHub mirrors of SROIE exist. They are **deliberately not used**:
taking data from a mirror to avoid the publisher's own access route defeats the
purpose of the restriction, and a mirror's provenance cannot be verified.

I was also unable to fetch the portal's downloads page directly to read its
terms verbatim — the request failed TLS certificate verification. The
registration requirement is documented in the competition's own materials.

## What unblocks it

The project owner registers on <https://rrc.cvc.uab.es/>, reads and accepts the
portal terms, and downloads Task 1–3 data for challenge 13. Then record the
terms here and set `status: ACQUIRED`.

## What it would contribute

1,000 scanned receipts (626 train / 347 test) with field annotations. Its value
here is specific and worth stating: **no certificate in the platform database
has ever completed OCR** (`../../../DATASET.md` §1), so the 16 OCR features and
10 consistency features currently have zero real observations. SROIE is the
cheapest way to exercise that half of the feature schema end to end.
