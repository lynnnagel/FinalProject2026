<div align="center">

<img src="docs/images/logo.png" alt="LURA — Don't Take the Bait" width="420">

**Real-time phishing detection for Gmail — Chrome Extension + FastAPI backend**

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![PyTorch](https://img.shields.io/badge/PyTorch-EE4C2C?logo=pytorch&logoColor=white)
![Chrome Extension](https://img.shields.io/badge/Chrome_Extension-4285F4?logo=googlechrome&logoColor=white)
[![Tests](https://github.com/lynnnagel/FinalProject2026/actions/workflows/tests.yml/badge.svg)](https://github.com/lynnnagel/FinalProject2026/actions/workflows/tests.yml)

Selected as the outstanding final project of the year.

<img src="docs/images/inbox.png" alt="Every message in the Gmail inbox carries a risk score before it is opened" width="720">

<sub>Every message is scored before it is opened — red for danger, amber for caution, green for safe.</sub>

</div>

---

## Overview

LURA scans every incoming Gmail message in real time and displays a risk score
(0–100) with a human-readable explanation of *why* the message was flagged.

Detection runs through a hybrid engine that combines fast, transparent rules
with a multilingual language model — so the system catches both known patterns
and novel attacks, in Hebrew and English.

## Features

- **Real-time scanning** — every inbox message scored in under 2 seconds
- **Colour-coded badges** — green (safe), orange (suspicious), red (danger) inline in Gmail
- **Explainable results** — each score lists the specific indicators that triggered it
- **Bilingual** — Hebrew and English detection
- **Known senders** — mark a correspondent the system has no way to recognise, so its
  mail stops being judged on phrasing alone. Damps the model only, never the rule checks
- **Guardian Mode** — email alerts to a supervisor when a monitored user receives phishing
- **Graceful degradation** — falls back to rules-only mode if the ML model is unavailable
- **Cached verdicts** — a message already scored is not re-run through the model, and
  stored results carry the scoring version so a change to the formula refreshes them

## How Detection Works

Two layers run in parallel and their scores are combined:

```
score = max( bert × damping + 0.5 × rules ,  rules )
```

See [Combining the two engines](#combining-the-two-engines) for why this is a
maximum rather than an average.

### Layer 1 — Heuristic engine (`detector.py`)

Nine weighted checks, capped at 100 points total:

| Check | Max points |
|---|---:|
| Brand impersonation — known company, sender on another domain | 45 |
| &nbsp;&nbsp;↳ brand named only in the body, with a link away from it | 30 |
| Suspicious keywords (50+ bilingual terms) | 40 |
| &nbsp;&nbsp;↳ weaker terms that also occur in legitimate mail | 16 |
| Impersonating an organisation via free email provider | 30 |
| Lookalike / spoofed sender patterns | 25 |
| Raw IP address in URL | 25 |
| Non-standard sending domain | 20 |
| Excessive number of links | 20 |
| Urgency language | 15 |
| URL shorteners | 15 |

Brand impersonation is the strongest single signal and the one the extension
relies on most in a real inbox: it is the only check that cannot be satisfied
by rewording, because it compares what the mail claims to be against the
domain it was actually sent from.

### Layer 2 — Multilingual BERT (`ML/bert_model.py`)

`bert-base-multilingual-cased`, fine-tuned for binary phishing classification.
It detects psychological manipulation from meaning and context rather than
keyword matching — catching messages that contain no individually suspicious words.

### Combining the two engines

Each engine produces an independent 0–100 score. They are combined as

```
score = max( bert × damping + 0.5 × rules ,  rules )
```

so the rules can reach 100 on their own — rules that identify a clear
impersonation do not need the model's agreement. BERT can classify a message
as phishing on its own too, but without support from the rules (a rule score
under 15) its score stops at 83, the top of the suspicious band (see below).
Agreement between them raises confidence rather than averaging it away.

`damping` (0.25) applies only when the mail was genuinely sent from a known
company's own domain. That is positive evidence of legitimacy, not merely the
absence of suspicion, and it targets a measured weakness of the model: the
training corpora contain almost no legitimate account or security mail, so
BERT scores a subscription renewal notice and a user-requested password reset
at 99.99 — the same as real phishing.

A second damping (0.10) covers genuine operational mail — an order
confirmation, a shipping notice, a receipt. The model flags these nearly every
time, because the training data holds almost no legitimate commercial mail.
It applies only when all four hold: the sender is a recognised company, the
text uses operational vocabulary, nothing asks for credentials or threatens
the account, and every link points to the sender's own domain or a known brand.

A damping for marketing mail (an unsubscribe link, an `(AD)` marker, offer
vocabulary) was also built and measured, and then removed: it needed no
verified sender, and it cost 488 missed phishing emails to save 2 false
alarms. `ML/ablation.py` keeps the comparison reproducible.

A third damping is the user's own. LURA knows large brands, but an inbox is full of
addresses no list contains — a local business, a teacher, a supplier. For those there is
no positive evidence of legitimacy at all, so ordinary mail is judged on phrasing alone.
Marking a sender as known supplies the missing evidence. It damps the model's score and
nothing else: if the rules find brand impersonation or a link to a forged domain, the
message is still flagged. A user may say they recognise an address; they may not say
ignore the evidence.

Since the feature lets a user weaken detection, its weak point is the user rather
than the server: an attacker does not need to break in, only to talk the victim into
marking their address. Three things stand in the way. The endpoints are scoped to the
token, so nobody can write to another account's list. An address the rule engine has
already found impersonation in is refused outright, with the finding quoted — if the
mail looks like a forgery, the person asking to trust it may well be the one being
deceived. And a whole free-mail provider cannot be trusted as a domain, which would
otherwise disable detection for every phishing message sent from Gmail; a single
address there is fine, since it concerns one person.

Where no engine has corroborating evidence, the score is capped at the top of the
suspicious band. The classification stands — the alert is recorded and the guardian
notified — but the figure shown does not claim a certainty resting on a single signal.

An earlier version averaged the two scores. It was replaced after measurement;
see [Results](#results).

### Risk thresholds

The classification threshold is the only calibrated value. The remaining bands
are derived from it, so they cannot drift apart when it is retuned.

| Score | Classification |
|---|---|
| ≥ 84 | High risk |
| ≥ 70 | Suspicious — classified as phishing |
| ≥ 42 | Caution |
| < 42 | Safe |

## Results

Measured at the configured threshold of 70, on a held-out test set of 14,862
emails — 7,218 phishing and 7,644 legitimate — deduplicated before the
train/test split.

| Metric | Result | Target |
|---|---:|---:|
| Overall accuracy | 99.4% | 85% |
| F1-score (phishing) | 0.993 | 0.88 |
| False negative rate | 0.7% | < 5% |
| False positive rate | 0.5% | — |

By language:

| | Samples | False alarms | Misses | Accuracy |
|---|---:|---:|---:|---:|
| Hebrew | 759 | 0 | 0 | 100% |
| English | 14,103 | 41 | 53 | 99.3% |

41 false alarms across 7,644 legitimate emails, and none at all in Hebrew.

An earlier revision of this section quoted 16,137 test emails at a threshold
of 57. Those figures predate three changes — spam relabelled as not-phishing,
a generator added for legitimate transactional mail, and the threshold raised
to 70 — and have been replaced. The per-experiment numbers, including the
threshold sweep these come from, are in [docs/findings.md](docs/findings.md).

### What the numbers cost to get

The first ensemble scored **52.8% accuracy with F1 0.121** on the test set of
the time, while BERT alone scored 99.4%. The weighted average was the cause.
It capped the model's contribution at `BERT_WEIGHT × 100 = 40`, below the
threshold then in force (57), so BERT could never cross on its own however
certain it was.
It also treated a rule score of 0 as evidence of legitimacy, when zero only
means the rules have nothing to say — which is also what happens when there is
no sender for three of the nine checks to read. Replacing the average with the
formula above recovered the full 99.4%.

Three limitations are worth stating. 96% of the corpus rows carry no `From`
line, so three rule checks cannot run on them; the extension always has a
sender from Gmail, making the deployed pipeline stronger than this figure
suggests. Leave-one-source-out validation drops to 67.2% accuracy, which
means part of any high score on public corpora reflects recognising the
dataset rather than recognising phishing. The rule engine is corpus-
independent and is what carries the system on mail it has never seen.

And the Hebrew corpus is generated, not collected. A classifier trained on
the sender address alone — no subject, no body, no links — reached a perfect
AUC on it: the generator was drawing each class's addresses from a separate
pool, so one field predicted the label. The generator was fixed to draw both
classes from the same pools. A perfect Hebrew score on generated mail is
still easier than real mail and should be read that way.

Trained on ~119,000 emails from multiple sources, including a Hebrew corpus
built specifically for this project.

## Installation

### 1. Get the data files

The datasets in `backend/ML/data/` are stored with [Git LFS](https://git-lfs.com).
Without it, a clone holds small pointer files instead of the CSVs, and
training or evaluation will fail.

```bash
git lfs install
git lfs pull
```

### 2. Install dependencies

```bash
cd backend
pip install -r requirements.txt
```

### 3. Configure environment variables

`backend/.env` is excluded from the repository because it holds secrets.
Create it from the template:

```bash
cd backend
cp env.example .env      # Windows: copy env.example .env
```

Then set:

| Variable | Description |
|---|---|
| `SMTP_USER` | Gmail address used to send alerts |
| `SMTP_PASSWORD` | Gmail **App Password** — not your regular password |

Generate an App Password at https://myaccount.google.com/apppasswords

### 4. Run the server

```bash
cd backend
uvicorn server:app --reload --port 8000
```

API docs are then available at http://localhost:8000/docs

### 5. Load the extension

Open `chrome://extensions` → enable **Developer mode** → **Load unpacked** →
select the `extension/` directory.

## BERT Model Checkpoint

The trained checkpoint (`backend/ML/checkpoints/best_model.pt`, ~678 MB) is
**not included** in this repository — it exceeds GitHub's 100 MB file size limit.

To regenerate it:

```bash
cd backend
python ML/train.py --data_dir ML/data --output_dir ML/checkpoints
```

Without the checkpoint the system still runs: `load_model()` returns `None` and
the engine automatically falls back to heuristics-only mode.

## Guardian Mode

The monitored user installs the extension and enters a supervisor's email
address in the settings. From that point on, whenever LURA detects phishing in
the monitored inbox, an alert email is sent automatically to the supervisor —
who does not need to install anything.

## Project Structure

```
backend/
├── API/                 Endpoints: auth, scan, stats, guardian, metrics
├── ML/                  BERT model, training, data preparation
│   └── data/            Training datasets (CSV)
├── detector.py          Heuristic engine — 9 weighted checks
├── scoring.py           Combines the two engines into one score
├── risk_levels.py       Score to risk band and user-facing wording
├── API/trusted.py       Per-user known-sender list
├── url_detector.py      URL analysis
├── email_service.py     Guardian alert emails (SMTP)
├── config.py            Environment configuration
├── database.py          SQLAlchemy setup
├── models.py            ORM models
├── server.py            FastAPI application
└── tests/               143 tests — see Testing below

extension/               Chrome Extension (content script + popup)
frontend/                Dashboard and authentication pages
docs/                    Findings, measurements and the project write-up
```

## Testing

```bash
cd backend
pytest -v
```

143 tests, all passing.

| File | Tests | Covers |
|---|---:|---|
| `test_api.py` | 53 | Every endpoint: scanning, auth, stats, guardian. Status codes, response shape, caching, and the rescan rules |
| `test_detector.py` | 36 | The rule engine — each of the nine checks, and the damping conditions |
| `test_trusted_senders.py` | 18 | The known-sender list, including the refusal to trust an address the rules found impersonation in |
| `test_models.py` | 10 | ORM models and their constraints |
| `test_javascript.py` | 26 | Static checks over the extension's content script |

Separately, `e2e/` holds 4 browser tests (Playwright) for the sign-in flow. They
run against a running server rather than in CI — see [e2e/README.md](e2e/README.md).

Fixtures live in `tests/conftest.py`. Every test runs against an in-memory
SQLite database created and dropped around it, so no test can see what another
one left behind, and the development database is never touched.

## Tech Stack

**Backend** — FastAPI, SQLAlchemy, SQLite, PyTorch, Transformers
**Frontend** — Vanilla JavaScript, HTML, CSS
**Extension** — Chrome Manifest V3