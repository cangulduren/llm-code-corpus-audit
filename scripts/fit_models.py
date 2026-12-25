"""Reproduce all Firth penalized logistic regression models (Tables 7, 8, and sensitivity analyses)
using profile penalized-likelihood 95% confidence intervals and penalized likelihood-ratio tests
(Heinze & Schemper, 2002).
"""
import ast
import hashlib
import json
import os
import warnings
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
from firth_regression import fit_firth

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH = os.path.join(ROOT, "data", "processed", "valid_analyzed_dataset.csv")
BANDIT_PATH = os.path.join(ROOT, "data", "processed", "bandit_per_sample.csv")
KEY_PATH = os.path.join(ROOT, "data", "annotation", "key.csv")
LABELS_PATH = os.path.join(ROOT, "data", "annotation", "final_labels_A.jsonl")

df = pd.read_csv(DATA_PATH)
bandit_df = pd.read_csv(BANDIT_PATH)
key_df = pd.read_csv(KEY_PATH)

with open(LABELS_PATH, "r", encoding="utf-8") as f:
    labels_A = [json.loads(line) for line in f]
annotated_A = pd.merge(key_df, pd.DataFrame(labels_A), on="item")

alpaca = df[(df["analysis_set"] == 1) & (df["dataset"] == "CodeAlpaca")].copy().reset_index(drop=True)
alpaca = alpaca.merge(bandit_df, on="sample_id", how="left")
alpaca["intercept"] = 1.0
alpaca["loc_10"] = alpaca["loc"] / 10.0
alpaca["cc"] = alpaca["cyclomatic_complexity"]
alpaca["instruction_words_10"] = alpaca["instruction_words"] / 10.0
alpaca["input_words_10"] = alpaca["input_words"] / 10.0
alpaca["is_script"] = (alpaca["snippet_type"] == "script").astype(float)

# Outcomes
alpaca["y_confirmed"] = alpaca["has_vuln"].copy()
alpaca.loc[alpaca["sample_id"] == "alpaca_17064", "y_confirmed"] = 0

flagged_annotated = annotated_A[annotated_A["stratum"] == "flagged"].set_index("sample_id")
alpaca["y_plausible"] = 0.0
for sid, row in flagged_annotated.iterrows():
    if row.get("relevant") == 1:
        alpaca.loc[alpaca["sample_id"] == sid, "y_plausible"] = 1.0

alpaca["y_no676"] = ((alpaca["y_confirmed"] == 1) & (alpaca["cwes"].astype(str).str.contains("CWE-703|CWE-400|CWE-617|CWE-78"))).astype(float)
alpaca["y_security"] = ((alpaca["y_confirmed"] == 1) & (alpaca["cwes"].astype(str).str.contains("CWE-676|CWE-78"))).astype(float)
alpaca["y_reliability"] = ((alpaca["y_confirmed"] == 1) & (alpaca["cwes"].astype(str).str.contains("CWE-703|CWE-400|CWE-617"))).astype(float)

# Token-non-overlapping classes (CWE-400 + CWE-78; and strict CWE-400)
alpaca["y_cwe400_78"] = ((alpaca["y_confirmed"] == 1) & (alpaca["cwes"].astype(str).str.contains("CWE-400|CWE-78"))).astype(float)
alpaca["req_cwe400_78"] = ((alpaca["req_CWE400"] == 1) | (alpaca["req_CWE78"] == 1)).astype(float)
alpaca["y_cwe400"] = ((alpaca["y_confirmed"] == 1) & (alpaca["cwes"].astype(str).str.contains("CWE-400"))).astype(float)

# Normalized-AST near-duplicate detection
class ASTNormalizer(ast.NodeTransformer):
    def __init__(self):
        self.var_map = {}
    def _v(self, name):
        if name not in self.var_map:
            self.var_map[name] = f"v{len(self.var_map)}"
        return self.var_map[name]
    def visit_FunctionDef(self, node):
        node.name = "fn"
        self.generic_visit(node)
        return node
    def visit_arg(self, node):
        node.arg = self._v(node.arg)
        node.annotation = None
        return node
    def visit_Name(self, node):
        if node.id not in {"eval", "exec", "compile", "__import__", "print", "len", "range", "int", "str", "float", "list", "dict", "set", "tuple", "os", "subprocess", "sys", "True", "False", "None", "Exception"}:
            node.id = self._v(node.id)
        return node
    def visit_Constant(self, node):
        if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return ast.Constant(value=0)
        if isinstance(node.value, str):
            return ast.Constant(value="STR")
        return node

def ast_fp(code):
    try:
        return hashlib.sha256(ast.dump(ASTNormalizer().visit(ast.parse(str(code))), include_attributes=False).encode()).hexdigest()
    except Exception:
        return hashlib.sha256(str(code).encode()).hexdigest()

alpaca["is_near_dup"] = alpaca["code"].apply(ast_fp).duplicated(keep="first")

# Bandit outcomes & network/XML import indicator
alpaca["y_bandit_mh"] = (alpaca["bandit_n_medium_high"].fillna(0) > 0).astype(float)
def has_non_b113(s):
    if pd.isna(s): return 0.0
    try: return 1.0 if any(t != "B113" for t in json.loads(s)) else 0.0
    except Exception: return 0.0
alpaca["y_bandit_nob113"] = alpaca["bandit_tests_medium_high"].apply(has_non_b113)

def has_net_xml(code):
    try: tree = ast.parse(str(code))
    except Exception: return 0.0
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names: mods.add(a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    return 1.0 if bool(mods & {"requests", "urllib", "urllib2", "urllib3", "xml", "ftplib"}) else 0.0
alpaca["net_xml"] = alpaca["code"].apply(has_net_xml)

# Strict cleaned lexicon (65 genuine construct requests across 125 flagged prompts)
NON_REQUEST_60 = {
    # CWE-676 NL (20; note alpaca_627 & 19163 are genuine CWE-78)
    "alpaca_495", "alpaca_569", "alpaca_2554", "alpaca_3832", "alpaca_5328",
    "alpaca_8107", "alpaca_9163", "alpaca_9661", "alpaca_11414", "alpaca_11724",
    "alpaca_11816", "alpaca_13250", "alpaca_13822", "alpaca_14367", "alpaca_14604",
    "alpaca_17783", "alpaca_18847", "alpaca_19403", "alpaca_19551", "alpaca_19930",
    # CWE-703 NL (15)
    "alpaca_1448", "alpaca_3389", "alpaca_7028", "alpaca_8292", "alpaca_10841",
    "alpaca_11474", "alpaca_13030", "alpaca_15143", "alpaca_16752", "alpaca_17101",
    "alpaca_17525", "alpaca_17853", "alpaca_18098", "alpaca_18604", "alpaca_19144",
    # CWE-400 NL / refactoring / annotator FP (18; note alpaca_5628 is genuine CWE-703)
    "alpaca_1510", "alpaca_2068", "alpaca_3151", "alpaca_3686", "alpaca_6069",
    "alpaca_6796", "alpaca_7889", "alpaca_9596", "alpaca_10037", "alpaca_11034",
    "alpaca_11133", "alpaca_14359", "alpaca_14415", "alpaca_15181", "alpaca_18032",
    "alpaca_18541", "alpaca_18818", "alpaca_19330",
    # CWE-78 non-OS-exec (7)
    "alpaca_2879", "alpaca_3660", "alpaca_7320", "alpaca_7342", "alpaca_15516",
    "alpaca_16419", "alpaca_17655",
}
alpaca["req_cleaned"] = ((alpaca["req_any"] == 1) & (~alpaca["sample_id"].isin(NON_REQUEST_60))).astype(float)

def report(name, sub_df, y_col, preds):
    X = sub_df[preds].values.astype(float)
    y = sub_df[y_col].values.astype(float)
    res = fit_firth(X, y)
    print(f"\n{'='*78}")
    print(f"MODEL: {name}")
    print(f"  Events: {int(y.sum())}/{len(y)} | Penalised LR chi2({res['df_overall']}) = {res['lr_overall']:.2f}, p = {res['p_overall']:.3g}")
    print(f"{'='*78}")
    print(f"{'Predictor':24s} {'OR':>10s} {'Profile PL 95% CI':>24s} {'p (LR)':>12s}")
    for p_name, odds, low, high, p_lr in zip(
        preds, res["odds_ratio"], res["ci_95_lower"], res["ci_95_upper"], res["p_value"]
    ):
        if p_name == "intercept":
            continue
        ci = f"[{low:.2f}, {high:.2f}]"
        print(f"{p_name:24s} {odds:10.2f} {ci:>24s} {p_lr:12.4g}")

if __name__ == "__main__":
    base = ["intercept", "loc_10", "cc", "instruction_words_10", "input_words_10", "req_any", "is_script"]
    report("Unadjusted LoC (Primary confirmed)", alpaca, "y_confirmed", ["intercept", "loc_10"])
    report("Table 7 Primary: Confirmed (49/8,054)", alpaca, "y_confirmed", base)
    report("Table 7 Rule-based flag (50/8,054)", alpaca, "has_vuln", base)
    report("Table 7 Exact duplicates removed (49/7,968)", alpaca[alpaca["duplicate_code"] == 0], "y_confirmed", base)
    report("Sensitivity: Normalized-AST near-duplicates removed (44/6,575)", alpaca[~alpaca["is_near_dup"]], "y_confirmed", base)
    report("Table 7 Without CWE-676 (32/8,054)", alpaca, "y_no676", base)
    report("Sensitivity: Plausible weakness (41/8,054)", alpaca, "y_plausible", base)
    report("Sensitivity: Security subset CWE-676/78 (20/8,054)", alpaca, "y_security", base)
    report("Sensitivity: Reliability subset CWE-703/400/617 (30/8,054)", alpaca, "y_reliability", base)
    report("Sensitivity: Cleaned lexicon (65 genuine requests)", alpaca, "y_confirmed", ["intercept", "loc_10", "cc", "instruction_words_10", "input_words_10", "req_cleaned", "is_script"])
    report("Sensitivity: Token-non-overlapping classes (CWE-400 + CWE-78)", alpaca, "y_cwe400_78", ["intercept", "loc_10", "cc", "instruction_words_10", "input_words_10", "req_cwe400_78", "is_script"])
    report("Sensitivity: Strict zero-token-overlap class (CWE-400 only)", alpaca, "y_cwe400", ["intercept", "loc_10", "cc", "instruction_words_10", "input_words_10", "req_CWE400", "is_script"])
    report("Table 8 Stratified Non-Network/XML Bandit MH (36/7,957)", alpaca[alpaca["net_xml"] == 0], "y_bandit_mh", base)
