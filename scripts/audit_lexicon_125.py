"""Bit-exact verification of the five post-hoc request lexicon regular expressions
and exact per-class breakdown (weak / safe genuine / non-request lexical FP)
of all 128 class matches across 125 unique flagged CodeAlpaca prompts.
"""
import os
import warnings
warnings.filterwarnings("ignore")

import pandas as pd
from scipy import stats

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH = os.path.join(ROOT, "data", "processed", "valid_analyzed_dataset.csv")

EXACT_LEXICON_REGEX = {
    "CWE-676": ("req_CWE676", r"\b(?:eval|evaluat\w*|exec|execut\w*|__import__)\b"),
    "CWE-703": ("req_CWE703", r"\b(?:try|except\w*|catch\w*|error\s+handl\w*|handle\s+errors?)\b"),
    "CWE-400": ("req_CWE400", r"\b(?:infinite\s+loop|while\s+true|forever|continuously|continuous|long[- ]running|server|unbounded)\b"),
    "CWE-617": ("req_CWE617", r"\b(?:assert|assertion)\b"),
    "CWE-78":  ("req_CWE78",  r"\b(?:os\.system|os\.popen|subprocess|shell|command[- ]line|terminal|system\s+command)\b"),
}

NON_REQUEST_PER_CLASS = {
    "CWE-676": {
        "alpaca_495", "alpaca_569", "alpaca_627", "alpaca_2554", "alpaca_3832",
        "alpaca_5328", "alpaca_8107", "alpaca_9163", "alpaca_9661", "alpaca_11414",
        "alpaca_11724", "alpaca_11816", "alpaca_13250", "alpaca_13822", "alpaca_14367",
        "alpaca_14604", "alpaca_17783", "alpaca_18847", "alpaca_19163", "alpaca_19403",
        "alpaca_19551", "alpaca_19930",
    },
    "CWE-703": {
        "alpaca_1448", "alpaca_3389", "alpaca_7028", "alpaca_8292", "alpaca_10841",
        "alpaca_11474", "alpaca_13030", "alpaca_15143", "alpaca_16752", "alpaca_17101",
        "alpaca_17525", "alpaca_17853", "alpaca_18098", "alpaca_18604", "alpaca_19144",
    },
    "CWE-400": {
        "alpaca_1510", "alpaca_2068", "alpaca_3686", "alpaca_5628", "alpaca_6069",
        "alpaca_6796", "alpaca_7889", "alpaca_9596", "alpaca_10037", "alpaca_11034",
        "alpaca_11133", "alpaca_14359", "alpaca_14415", "alpaca_15181", "alpaca_18032",
        "alpaca_18541", "alpaca_18818", "alpaca_19330",
    },
    "CWE-617": set(),
    "CWE-78": {
        "alpaca_2879", "alpaca_3660", "alpaca_7320", "alpaca_7342", "alpaca_15516",
        "alpaca_16419", "alpaca_17655",
    },
}


def main():
    df = pd.read_csv(DATA_PATH)
    alp = df[(df["analysis_set"] == 1) & (df["dataset"] == "CodeAlpaca")].copy().reset_index(drop=True)
    alp["y_confirmed"] = alp["has_vuln"].copy()
    alp.loc[alp["sample_id"] == "alpaca_17064", "y_confirmed"] = 0

    print("=" * 78)
    print("BIT-EXACT LEXICON REGEX VERIFICATION & PER-CLASS BREAKDOWN (TABLE 6)")
    print("=" * 78)

    genuine_any = set()
    for cwe, (col, pat) in EXACT_LEXICON_REGEX.items():
        matched = alp["prompt"].fillna("").str.contains(pat, case=False, regex=True)
        actual = alp[col] == 1
        assert (matched == actual).all(), f"Regex mismatch on {cwe}"
        sub = alp[actual]
        weak_same = set(sub[sub["cwes"].astype(str).str.contains(cwe)]["sample_id"])
        nl_ids = (set(sub["sample_id"]) & NON_REQUEST_PER_CLASS[cwe]) - weak_same
        safe_ids = set(sub["sample_id"]) - weak_same - nl_ids
        genuine_any |= (weak_same | safe_ids) - {"alpaca_3151"}
        print(f"  {cwe:8s}: n={len(sub):2d} (0 FP, 0 FN vs dataset) | weak={len(weak_same):2d} | safe={len(safe_ids):2d} | non-request={len(nl_ids):2d}")

    fl125 = alp[alp["req_any"] == 1].copy()
    fl125["genuine"] = fl125["sample_id"].isin(genuine_any)
    g_n = int(fl125["genuine"].sum())
    g_w = int((fl125["genuine"] & (fl125["y_confirmed"] == 1)).sum())
    g_s = g_n - g_w
    fp_n = len(fl125) - g_n

    print(f"\nUnique lexicon-flagged prompts: {len(fl125)} (128 class matches across 3 multi-class prompts)")
    print(f"  Genuine construct requests: {g_n}/125 ({g_n/len(fl125):.1%}) -> {g_w} confirmed weak, {g_s} safe")
    print(f"  Non-request lexical FPs   : {fp_n}/125 ({fp_n/len(fl125):.1%}) -> 2 confirmed weak (alpaca_3151, alpaca_15516), {fp_n-2} safe")

    p_prim = stats.fisher_exact([[24, 125 - 24], [25, 7929 - 25]])
    p_clean = stats.fisher_exact([[g_w, g_s], [49 - g_w, (8054 - g_n) - (49 - g_w)]])
    print(f"\nCorpus-wide Fisher exact tests (confirmed n=49):")
    print(f"  Primary (24/125 vs 25/7,929): OR = {p_prim.statistic:.2f}, p = {p_prim.pvalue:.2e}")
    print(f"  Cleaned ({g_w}/{g_n} vs {49-g_w}/{8054-g_n}): OR = {p_clean.statistic:.2f}, p = {p_clean.pvalue:.2e}")
    print("=" * 78)


if __name__ == "__main__":
    main()
