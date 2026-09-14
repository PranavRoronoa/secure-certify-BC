dataset_name: doctamper
license: Non-commercial; "licensed to universities and research institutions"
source_url: https://github.com/qcf-568/DocTamper
retrieved_at: NOT_RETRIEVED
status: PENDING
document_type: other
paper: https://openaccess.thecvf.com/content/CVPR2023/html/Qu_Towards_Robust_Tampered_Text_Detection_in_Document_Image_New_Dataset_CVPR_2023_paper.html
paper_venue: CVPR 2023 — "Towards Robust Tampered Text Detection in Document Image"
blocker: password released only to a full-time university or research-institute employee

---

# DocTamper — PENDING

**Not downloaded. The access condition cannot be satisfied by me, and should
not be worked around.**

## Why it is pending

The archives are password-protected. The authors release the password only on
request, and their stated conditions are specific:

> the dataset is *"for non-commercial use only and is currently licensed to
> universities and research institutions"*

The request must come from an **education email address**, explain the intended
purpose, and the applicant must be *"a full-time employee of a university or
research institute"* and sign an application form.

A final-year student is not a full-time employee of an institution. This is
therefore not something I can obtain, and not something to route around —
mirrors, leaked passwords, or third-party re-uploads would all breach the terms
the authors set.

## What unblocks it

A supervisor or faculty member applies on the project's behalf, from their
institutional address, naming this project as the purpose. **Request early** —
this is the single highest-value corpus of the survey, and approval takes time.

## What it would contribute

170,000 document images — 120,000 train, and a test set of 30,000 / 2,000 /
18,000 across three subsets, built from 50,562 collected documents (contracts,
invoices, receipts; bilingual). Copy-move, splicing, and generative text edits,
with tampered-text localisation.

It is the right source for **EfficientNet-B0 domain pretraining**: no other
available corpus offers document-domain manipulation at that scale.

**The plan must not depend on it.** If approval does not arrive, the visual
stage falls back to ImageNet-pretrained weights fine-tuned on this project's
own synthetic certificates, and the report should say so plainly rather than
implying the stronger pretraining was used.
