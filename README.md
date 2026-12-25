# Replication Package: Programming-Language Heterogeneity and Prompt-Requested Code Smells and Weaknesses in LLM Code Corpora

This repository contains the complete replication package for the empirical study:
> **"Programming-language heterogeneity and prompt-requested code smells and weaknesses in two large language model code corpora: A validated static audit of MBPP and CodeAlpaca"**  
> *Pamukkale University Journal of Engineering Sciences (PAJES)*  
> Manuscript ID: 2039152 (Revision 2 — Minor Revision)

---

## 1. Overview & Data Availability

* **Double-Anonymous Peer-Review Access:** An anonymised mirror of this repository is hosted at:  
  `https://anonymous.4open.science/r/llm-code-corpus-audit-DC03/`
* **Archival Deposit:** A permanent archival DOI (Zenodo) will be established upon completion of peer review and acceptance to preserve double-blind integrity.
* **Contents:**
  * Complete AST parsing, structural metric extraction, and detection rules for 5 CWE-mapped patterns.
  * Bit-exact *post hoc* request lexicon regular expressions and manual per-class audit of all 125 flagged prompts (`audit_lexicon_125.py`).
  * Expert annotation codebook (`codebook.md`), sample definitions, random seeds, and strata sizes (`E`: $N_E = 698, n_E = 169$; `R`: $N_R = 8,280, n_R = 131$).
  * Raw independent labels from two blind expert researchers (`labels_annotator1_*`, `labels_annotator2_*`), adjudication logs (`adjudication.jsonl`), and consolidated final labels (`final_labels_*`) across all 1,100 annotated items (Samples A–D).
  * Heinze & Schemper (2002) Firth-penalised logistic regression with exact profile penalised-likelihood 95% confidence intervals and penalised likelihood-ratio tests (`firth_regression.py`, `fit_models.py`).
  * All 10 data tables (CSV) reported in the paper and supplementary materials.

---

## 2. Directory Structure

```
replication_package/
├── README.md                          # This documentation file
├── requirements.txt                   # Python package dependencies
├── reproduce_all.py                   # Master replication script (runs all 8 checks)
├── data/
│   ├── annotation/
│   │   ├── codebook.md                # Annotation codebook for Tasks A, B, C, and D
│   │   ├── _frozen_manifest.json      # SHA-256 integrity hashes & blinded annotator roles
│   │   ├── key.csv                    # Sampling strata, item mappings, and seeds (1,100 items)
│   │   ├── items_*.jsonl              # Sampled items for Tasks A, B, C, and D (held-out)
│   │   ├── labels_annotator1_*.jsonl  # Annotator 1 raw independent labels (Samples A–D)
│   │   ├── labels_annotator2_*.jsonl  # Annotator 2 raw independent labels (Samples A–D)
│   │   ├── adjudication.jsonl         # Adjudication notes for the 15 disagreeing fields
│   │   ├── disagreements.jsonl        # Log of initial disagreements
│   │   └── final_labels_*.jsonl       # Adjudicated gold-standard labels (Samples A–D)
│   └── processed/
│       ├── valid_analyzed_dataset.csv # Analyzed corpus (9,953 parseable instances)
│       ├── bandit_per_sample.csv      # Bandit 1.9.4 findings per instance
│       ├── results.json               # Machine-readable results single source of truth
│       └── summary_statistics.json    # Corpus-wide descriptive statistics
├── scripts/
│   ├── firth_regression.py            # Firth regression with profile PL CIs & LR tests
│   ├── fit_models.py                  # All Table 7, Table 8 & sensitivity Firth models
│   ├── analyze_safe_alternatives.py   # Audit of safe alternatives & unrequested weaknesses
│   ├── compute_recall_ci.py           # Stratified recall, CP bounds & implied recall lower bounds
│   ├── audit_unflagged_regex.py       # Broad-regex & structural screening of 8,004 unflagged routines
│   ├── audit_lexicon_125.py           # Bit-exact 5 regexes & per-class breakdown (125 prompts)
│   ├── audit_heldout_prompts.py       # Held-out audit of 400 unflagged prompts (Sample D)
│   ├── validate_mccabe.py             # Validation of AST CC against standard library mccabe
│   └── analyze_py2.py                 # Forensic Python 2 syntax audit across non-parseables
└── tables/
    ├── Table1_Corpus_Composition.csv
    ├── ...
    └── Supplementary_Power_Simulation.csv
```

---

## 3. One-Click Reproduction

```bash
pip install -r requirements.txt
python reproduce_all.py
```

### Summary of Verified Outputs (Revision 2)

1. **Firth Penalised Logistic Regression (`scripts/fit_models.py`, Profile PL 95% CIs & LR $p$-values):**
   * Unadjusted LoC: $\text{OR} = 1.34$ [0.76, 1.83], $p = 0.275$.
   * Primary confirmed (49/8,054): $\text{OR}_{\text{req}} = 74.22$ [40.64, 135.60], $p = 9.21 \times 10^{-32}$; $\text{OR}_{\text{LoC}} = 1.47$ [0.65, 2.07], $p = 0.343$.
   * Normalized-AST near-duplicates removed (44/6,575; 1,479 near-duplicates removed): $\text{OR}_{\text{req}} = 65.83$ [35.04, 123.83], $p = 3.88 \times 10^{-28}$; $\text{OR}_{\text{LoC}} = 1.39$ [0.60, 1.99], $p = 0.434$.
   * Without CWE-676 (32/8,054): $\text{OR}_{\text{req}} = 53.75$ [25.77, 110.71], $p = 7.48 \times 10^{-19}$; $\text{OR}_{\text{LoC}} = 1.57$ [0.76, 2.14], $p = 0.163$.
   * Plausible weakness (41/8,054): $\text{OR}_{\text{req}} = 55.32$ [28.39, 106.05], $p = 6.45 \times 10^{-22}$; $\text{OR}_{\text{LoC}} = 1.57$ [0.72, 2.14], $p = 0.190$.
   * Security subset (CWE-676, CWE-78; 20/8,054): $\text{OR}_{\text{req}} = 143.27$ [55.78, 388.96], $p = 1.94 \times 10^{-19}$; $\text{OR}_{\text{LoC}} = 0.12$ [0.01, 1.00], $p = 0.051$.
   * Reliability smells subset (CWE-703, CWE-400, CWE-617; 30/8,054): $\text{OR}_{\text{req}} = 46.16$ [21.39, 97.22], $p = 5.19 \times 10^{-16}$; $\text{OR}_{\text{LoC}} = 1.59$ [0.77, 2.15], $p = 0.153$.
   * Cleaned lexicon (65 strict genuine requests): $\text{OR}_{\text{req}} = 143.34$ [74.85, 275.30], $p = 4.59 \times 10^{-35}$; $\text{OR}_{\text{LoC}} = 1.51$ [0.69, 2.07], $p = 0.253$.
   * Token-non-overlapping classes: CWE-400 + CWE-78 (9 events): $\text{OR}_{\text{req}} = 187.59$ [48.49, 766.61], $p = 3.22 \times 10^{-10}$; CWE-400 alone (7 events): $\text{OR}_{\text{req}} = 183.58$ [36.06, 862.70], $p = 3.75 \times 10^{-7}$.
   * Stratified non-network/XML Bandit medium/high subset (36/7,957): $\text{OR}_{\text{req}} = 48.03$ [21.83, 102.22], $p = 2.39 \times 10^{-15}$; $\text{OR}_{\text{LoC}} = 1.86$ [1.12, 2.55], $p = 0.026$; $\text{OR}_{\text{CC}} = 0.56$ [0.38, 0.77], $p = 9.38 \times 10^{-5}$.

2. **Exact Request Lexicon Regular Expressions (`scripts/audit_lexicon_125.py`):**
   Case-insensitive regexes verified with **0 FP, 0 FN** against `valid_analyzed_dataset.csv` across all 8,054 CodeAlpaca prompts:
   * **CWE-676 (38 matches: 9 weak, 7 safe, 22 non-req):** `\b(?:eval|evaluat\w*|exec|execut\w*|__import__)\b`
   * **CWE-703 (51 matches: 7 weak, 29 safe, 15 non-req):** `\b(?:try|except\w*|catch\w*|error\s+handl\w*|handle\s+errors?)\b`
   * **CWE-400 (27 matches: 3 weak, 6 safe, 18 non-req):** `\b(?:infinite\s+loop|while\s+true|forever|continuously|continuous|long[- ]running|server|unbounded)\b`
   * **CWE-617 (2 matches: 2 weak, 0 safe, 0 non-req):** `\b(?:assert|assertion)\b`
   * **CWE-78 (10 matches: 2 weak, 1 safe, 7 non-req):** `\b(?:os\.system|os\.popen|subprocess|shell|command[- ]line|terminal|system\s+command)\b`
   * Across 125 unique flagged prompts: **65/125 (52.0%)** strict genuine construct requests (22 confirmed weak, 43 safe), **60/125 (48.0%)** non-request lexical false positives; conditional precision on flagged snippets **91.7%** (22/24).

3. **Stratified Recall & Implied Lower Bounds (`scripts/compute_recall_ci.py`):**
   * Population-weighted CWE-400 recall: **62.9%** (bootstrap 95% CI [36.1%, 100.0%]; $N_E = 698, n_E = 169$, 1 miss $\Rightarrow \hat{\mathrm{FN}} = 4.13$; $N_R = 8,280, n_R = 131$, 0 misses).
   * Implied corpus-wide recall lower bounds over 8,004 unflagged CodeAlpaca routines: **≥ 20.1%** overall at 2.43% bound ($n = 150$, ≤ 194 misses; 1.0%–8.5% per class) and **≥ 33.4%** overall at 1.22% bound ($n = 300$, ≤ 98 misses; 2.0%–15.5% per class).

4. **Held-Out Prompt Audit (`scripts/audit_heldout_prompts.py`):**
   * Sample D ($n = 400$ random unflagged prompts, seed 42): 100.0% raw agreement (400/400), Cohen's $\kappa$ undefined ($0/0$), 0/400 requests, exact 95% Clopper–Pearson CI [0.00%, 0.92%], NPV ≥ 99.08%.

---

## 4. Ethics & Anonymity Statement

This replication package has been sanitised in strict compliance with double-anonymous peer-review standards. All identifying author details have been removed from the code, metadata, and git history.
