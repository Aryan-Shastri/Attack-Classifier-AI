# Model Card — Random Forest Extended (Default Candidate)

## Model Details

- **Model File:** `models/random_forest_extended.joblib` (`RandomForestClassifier`, scikit-learn `1.9.1`)
- **Selection Basis:** Highest observed Macro F1-score (`73.86%`) on the temporal test split.
- **Input Features (12):** `hour`, `day_of_week`, `is_weekend`, `request_count_so_far`, `time_gap_seconds`, `has_secondary_ip`, `time_gap_missing`, `payload_length`, `payload_entropy`, `has_payload`, `user_agent_length`, `has_user_agent`.
- **Target Classes (7):** `code_injection` (0), `command_injection` (1), `path_traversal` (2), `reconnaissance` (3), `sqli` (4), `unknown` (5), `xss` (6).

## Training & Evaluation Data

- **Original Dataset:** 2,132,280 records from `data/cj.log`.
- **Label Source:** Rule-based weak supervision (Practical 4), **not** independently confirmed SOC incidents.
- **Undersampled Training Set:** 21,668 records across 7 categories.
- **Temporal Test Set:** 426,460 records across 5 categories (`code_injection` and `xss` had **0** test records; `sqli` had **1** test record).

## Historical Temporal-Test Performance

| Model | Accuracy | Balanced Accuracy | Macro F1 |
|---|---:|---:|---:|
| Random Forest — Extended | 98.49% (420,014 / 426,460) | 71.84% | 73.86% |
| Decision Tree — Extended | 98.74% | 71.94% | 71.12% |
| Logistic Regression — Extended | 97.46% | 53.68% | 54.04% |
| Dummy Classifier | 94.30% | 20.00% | 19.41% |

## Limitations & Intended Use

- **Intended Use:** On-demand batch triage and exploratory log analysis for `cj.log`-compatible schemas.
- **Unsuitable Use:** Autonomous blocking/IPS, compliance certification, or claiming `unknown` traffic is benign.
- **Probability Calibration:** `predict_proba()` outputs are not calibrated probabilities; low-confidence flags (`< 0.60` default) indicate review priority without altering the predicted class.
- **Cold-Start History:** Per-IP behavioral features depend on prior events within the uploaded file.
