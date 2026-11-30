"""Shared metrics. Unresolved predictions (None) stay in the denominator of
Coverage and are never counted as Safe."""


def confusion(truths, preds):
    tp = fn = fp = tn = u_pos = u_neg = 0
    for t, p in zip(truths, preds):
        if p is None:
            u_pos += t
            u_neg += not t
        elif t:
            tp += p
            fn += not p
        else:
            fp += p
            tn += not p
    n_pos, n_neg = tp + fn + u_pos, fp + tn + u_neg

    def pct(a, b):
        return round(100 * a / b, 2) if b else None

    return {
        "N": n_pos + n_neg, "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "Unresolved_pos": u_pos, "Unresolved_neg": u_neg,
        "Recall (%)": pct(tp, tp + fn),          # decided cases only
        "FPR (%)": pct(fp, fp + tn),             # decided cases only
        "Accuracy (%)": pct(tp + tn, tp + fn + fp + tn),
        "End-to-end Recall (%)": pct(tp, n_pos),  # unresolved count as missed
        "Coverage (%)": pct(tp + fn + fp + tn, n_pos + n_neg),
    }


def parse_pred(value):
    """CSV cell -> True / False / None. Anything else (REVIEW, ERROR, '') is None."""
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    return {"true": True, "false": False}.get(text)
