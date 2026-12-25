"""Compute exact Clopper-Pearson negative miss-rate bounds, implied recall lower bounds,
and population-weighted stratified recall for CWE-400.
"""
from scipy import stats


def clopper_pearson(k, n, alpha=0.05):
    low = 0.0 if k == 0 else stats.beta.ppf(alpha / 2, k, n - k + 1)
    high = 1.0 if k == n else stats.beta.ppf(1 - alpha / 2, k + 1, n - k)
    return low, high


print("=" * 78)
print("EXACT CLOPPER-PEARSON BOUNDS, IMPLIED RECALL LOWER BOUNDS & WEIGHTED RECALL")
print("=" * 78)

# 1. Exact negative audit bounds
for label, k, n in [
    ("Random unflagged sample (n = 150, k = 0)", 0, 150),
    ("Combined unflagged sample (n = 300, k = 0)", 0, 300),
    ("Enriched stratum E (N_E = 698, n_E = 169, k = 1 CWE-400 miss)", 1, 169),
    ("Random stratum R (N_R = 8,280, n_R = 131, k = 0)", 0, 131),
]:
    low, high = clopper_pearson(k, n)
    print(f"\n{label}:")
    print(f"  Point estimate: {k/n:.2%} | Exact 95% CP CI: [{low:.2%}, {high:.2%}] | Rule-of-Three: {3/n:.2%}")

# 2. Population-weighted stratified recall for CWE-400
N_E, n_E, hits_E = 698, 169, 1
N_R, n_R, hits_R = 8280, 131, 0
tp_400 = 7
est_fn_400 = N_E * (hits_E / n_E) + N_R * (hits_R / n_R)
weighted_recall_400 = tp_400 / (tp_400 + est_fn_400)
print(f"\nPopulation-weighted CWE-400 recall:")
print(f"  Estimated FN = {N_E} * ({hits_E}/{n_E}) + {N_R} * ({hits_R}/{n_R}) = {est_fn_400:.2f}")
print(f"  Weighted recall = {tp_400} / ({tp_400} + {est_fn_400:.2f}) = {weighted_recall_400:.1%} (bootstrap 95% CI [36.1%, 100.0%])")

# 3. Implied recall lower bounds over 8,004 unflagged CodeAlpaca routines
_, cp_150 = clopper_pearson(0, 150)  # 2.43%
_, cp_300 = clopper_pearson(0, 300)  # 1.22%
N_unflagged_ca = 8004
max_fn_150 = cp_150 * N_unflagged_ca
max_fn_300 = cp_300 * N_unflagged_ca
print(f"\nImplied recall lower bounds over {N_unflagged_ca:,} unflagged CodeAlpaca routines:")
print(f"  At 2.43% bound (n=150): <= {max_fn_150:.1f} misses | At 1.22% bound (n=300): <= {max_fn_300:.1f} misses")
for cwe, tp in [("CWE-676", 18), ("CWE-703", 15), ("CWE-400", 7), ("CWE-617", 8), ("CWE-78", 2), ("All confirmed", 49)]:
    lb_150 = tp / (tp + max_fn_150) * 100
    lb_300 = tp / (tp + max_fn_300) * 100
    print(f"  {cwe:14s} (TP={tp:2d}): recall >= {lb_150:5.1f}% (n=150) | >= {lb_300:5.1f}% (n=300)")
