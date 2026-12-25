import numpy as np
from scipy import stats
from scipy.optimize import brentq, minimize_scalar


def pen_loglik(X, y, beta):
    """Firth penalised log-likelihood: l*(beta) = l(beta) + 0.5 * ln|I(beta)|."""
    eta = np.clip(X @ beta, -30, 30)
    pi = 1.0 / (1.0 + np.exp(-eta))
    w = np.maximum(pi * (1.0 - pi), 1e-15)
    info = (X.T * w) @ X
    sign, logdet = np.linalg.slogdet(info)
    if sign <= 0:
        return -1e30
    ll = np.sum(
        y * np.log(np.maximum(pi, 1e-15))
        + (1.0 - y) * np.log(np.maximum(1.0 - pi, 1e-15))
    )
    return ll + 0.5 * logdet


def fit_firth_constrained(X, y, fixed_idx=None, fixed_val=0.0, init_beta=None, max_iter=150, tol=1e-9):
    """Fit Firth penalized logistic regression, optionally fixing beta[fixed_idx] = fixed_val.
    Uses Newton-Raphson with backtracking line search on the penalized log-likelihood.
    Reference: Heinze & Schemper (2002), Statistics in Medicine, 21(16), 2409-2419.
    """
    n, p = X.shape
    beta = np.zeros(p) if init_beta is None else init_beta.copy()
    if fixed_idx is not None:
        beta[fixed_idx] = fixed_val
        free = [j for j in range(p) if j != fixed_idx]
    else:
        free = list(range(p))

    ll_curr = pen_loglik(X, y, beta)
    for it in range(max_iter):
        eta = np.clip(X @ beta, -30, 30)
        pi = 1.0 / (1.0 + np.exp(-eta))
        w = np.maximum(pi * (1.0 - pi), 1e-15)
        info = (X.T * w) @ X
        try:
            info_inv = np.linalg.inv(info)
        except np.linalg.LinAlgError:
            info_inv = np.linalg.pinv(info)
        H_diag = np.sum((X @ info_inv) * (X * w[:, None]), axis=1)
        u_star = X.T @ (y - pi + H_diag * (0.5 - pi))

        if fixed_idx is not None:
            info_ff = info[np.ix_(free, free)]
            try:
                step_f = np.linalg.solve(info_ff, u_star[free])
            except np.linalg.LinAlgError:
                step_f = np.linalg.pinv(info_ff) @ u_star[free]
            delta = np.zeros(p)
            delta[free] = step_f
        else:
            delta = info_inv @ u_star

        max_d = np.max(np.abs(delta))
        if max_d > 5.0:
            delta = delta * (5.0 / max_d)

        step = 1.0
        improved = False
        for _ in range(30):
            beta_try = beta + step * delta
            ll_try = pen_loglik(X, y, beta_try)
            if ll_try >= ll_curr - 1e-12:
                beta = beta_try
                ll_curr = ll_try
                improved = True
                break
            step *= 0.5
        if not improved or np.max(np.abs(step * delta)) < tol:
            break

    eta = np.clip(X @ beta, -30, 30)
    pi = 1.0 / (1.0 + np.exp(-eta))
    w = np.maximum(pi * (1.0 - pi), 1e-15)
    info = (X.T * w) @ X
    info_inv = np.linalg.pinv(info)
    se = np.sqrt(np.maximum(np.diag(info_inv), 1e-15))
    return beta, se, ll_curr


def fit_firth(X, y, max_iter=150, tol=1e-9):
    """Firth penalized logistic regression returning profile PL CIs and LR tests."""
    beta, se, ll_full = fit_firth_constrained(X, y, max_iter=max_iter, tol=tol)
    res0 = minimize_scalar(
        lambda b0: -pen_loglik(X, y, np.concatenate([[b0], np.zeros(X.shape[1] - 1)])),
        bounds=(-15, 5),
        method="bounded",
    )
    ll_null = -res0.fun
    lr_overall = max(2.0 * (ll_full - ll_null), 0.0)
    df_overall = X.shape[1] - 1
    p_overall = stats.chi2.sf(lr_overall, df_overall)

    crit = stats.chi2.ppf(0.95, 1)
    target_ll = ll_full - 0.5 * crit

    ci_low = np.full(X.shape[1], np.nan)
    ci_high = np.full(X.shape[1], np.nan)
    lr_chi2 = np.full(X.shape[1], np.nan)
    p_lr = np.full(X.shape[1], np.nan)
    p_wald = 2.0 * stats.norm.sf(np.abs(beta / se))

    for j in range(1, X.shape[1]):
        _, _, ll_red = fit_firth_constrained(X, y, fixed_idx=j, fixed_val=0.0, init_beta=beta)
        lr_j = max(2.0 * (ll_full - ll_red), 0.0)
        lr_chi2[j] = lr_j
        p_lr[j] = stats.chi2.sf(lr_j, 1)

        def prof_diff(val):
            _, _, ll_v = fit_firth_constrained(X, y, fixed_idx=j, fixed_val=val, init_beta=beta)
            return ll_v - target_ll

        step = max(se[j], 0.1)
        lo = beta[j] - step
        for _ in range(40):
            if prof_diff(lo) < 0:
                break
            lo -= step
            step *= 1.5
        try:
            ci_low[j] = np.exp(brentq(prof_diff, lo, beta[j], xtol=1e-5))
        except Exception:
            ci_low[j] = np.exp(beta[j] - 1.96 * se[j])

        step = max(se[j], 0.1)
        hi = beta[j] + step
        for _ in range(40):
            if prof_diff(hi) < 0:
                break
            hi += step
            step *= 1.5
        try:
            ci_high[j] = np.exp(brentq(prof_diff, beta[j], hi, xtol=1e-5))
        except Exception:
            ci_high[j] = np.exp(beta[j] + 1.96 * se[j])

    return {
        "beta": beta,
        "se": se,
        "odds_ratio": np.exp(beta),
        "ci_95_lower": ci_low,
        "ci_95_upper": ci_high,
        "lr_chi2": lr_chi2,
        "p_value": p_lr,
        "p_wald": p_wald,
        "lr_overall": lr_overall,
        "df_overall": df_overall,
        "p_overall": p_overall,
    }
