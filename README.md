# PhishLab

A local Python dashboard for reviewing suspicious emails. Paste a message, inspect the evidence and export a report explaining why the message was flagged.

## A review in pictures

These screenshots use simulated emails. In the first example, the rules and the classifier both flagged an urgent credential request. The 45/100 score measures rule points alone.

![Review recommended with a rule score of 45 and an ML flag](screenshots/detection.webp)

<details>
<summary>Open the email form and optional explanation</summary>

The form accepts a message, subject, sender and optional headers.

![PhishLab email review form](screenshots/dashboard.webp)

Qwen suggests the topic. PhishLab highlights wording that creates time pressure and recommends checking the account independently.

![Local explanation of an urgent account suspension message](screenshots/explanation.webp)

</details>

<details>
<summary>See a critical alert that the classifier missed</summary>

The rules assigned 90 points despite no ML flag. The report highlights possible impersonation, an IP-based link and a suspicious filename.

![Critical rule score of 90 with no ML flag](screenshots/critical.webp)

</details>

<details>
<summary>Explore scan history and risk charts</summary>

Of four demo scans, two were flagged by both detectors and one by rules alone. The first scan ran before the model was available, so it appears in the risk charts but outside the detector comparison.

![Four scans with three available classifier results](screenshots/history.webp)

The three medium scores and one critical score illustrate how the dashboard tracks rule findings over time. These counts describe the demo session only.

![Risk distribution, score timeline and filters for four demo scans](screenshots/charts.webp)

</details>

## Why two detectors?

A short request for gift card numbers can score only 15/100 while the text classifier still recommends review. PhishLab shows the two findings separately so an analyst can see what triggered the decision.

- The rules check sender lookalikes, message wording, link patterns, filenames and supplied authentication results. A score of 30 or higher triggers review.
- A TF-IDF vectorizer converts the subject and body into weighted text features. A logistic regression classifier can trigger review independently. The numeric score comes from rules alone.
- Experimental payment and credential checks provide additional guidance. They cannot change the decision. Optional Ollama explanations also leave the decision unchanged.
- SQLite stores scan metrics and timestamps for the history dashboard. Reports can contain sensitive details. Use synthetic examples for demonstrations.

## Run locally on Windows

From the extracted folder containing this README, use PowerShell with Python 3.12. The virtual environment keeps dependencies separate from other projects.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe train.py
.\.venv\Scripts\python.exe check17.py
.\.venv\Scripts\python.exe -m streamlit run phishlab_phase17.py --server.address 127.0.0.1
```

Training downloads two public datasets and verifies their expected digests. A changed file stops the run. The script preserves an existing model. If you already trained Phase 13B, you can instead copy your own trusted phase13b_model.joblib into this folder and use your existing compatible Python environment. Never load untrusted joblib files.

The app also runs in rules-only mode without the model. The full test suite needs the model. It uses a temporary database and mocks AI calls. Look for “Phase 17 checks passed.” The optional AI feature expects qwen2.5:3b at 127.0.0.1 port 11434. Generating an explanation sends up to 200 subject and 2,000 body characters to that endpoint. Check where any local tunnel forwards data.

## Try a scan

Use sender manager@company.example, subject “Office supplies” and message “Send me the gift card numbers.” Check the decision, the separate preview warning and the exported text report. Clear the form and open Scan history to see the recorded metrics.

## Evaluation and limitations

The Phase 13B model used 15,450 training examples including 24 constructed examples. The following results combine that classifier with V2.6 rules at the review threshold of 30. The preview and optional AI are excluded.

| Evaluation set | Phishing detected | Legitimate emails flagged |
| --- | ---: | ---: |
| Original regression | 982/1,000 (98.20%) | 25/1,000 (2.50%) |
| Synthetic development | 665/721 (92.23%) | 148/275 (53.82%) |

These are historical development results. The training script checks the original regression set. The synthetic results came from a separate experiment. The sharp increase in false alarms shows why a single benchmark cannot predict inbox performance. Similar templates may remain. Independent validation is outstanding.

The app examines pasted text. It does not open links, inspect file contents or independently authenticate a sender. A low score cannot establish safety. This is a learning project for manual triage.

## Data sources

- [Phishing Email Dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset) for training and regression checks
- [Phishing and benign email dataset](https://huggingface.co/datasets/Teddyha/phishing_benign_email_dataset) for excluding exact overlaps
- [LLMGen Phishing Email Dataset](https://huggingface.co/datasets/Dizzzy0x00/LLMGen-Phishing-Email-Dataset) for the earlier synthetic evaluation

Review the source terms before reusing data. This repository excludes datasets, trained models, scan databases and exported reports.
