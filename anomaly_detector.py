"""
DNS-Tunnel-Guard — Dynamic Behavioral & Statistical Anomaly Detection Engine

Evaluates DNS queries dynamically across all logged records without hardcoded
entropy or subdomain-length thresholds. Combines:
  1. Deduplicated robust lexical statistics (entropy, length, digit & transition randomness)
  2. Behavioral pattern analysis across logged records (unique subdomain churn per base
     domain, base-domain aggregate randomness, client-domain burst diversity)
  3. Unsupervised IsolationForest novelty signal (when enough unique domains exist)
"""

from collections import Counter, defaultdict
from dataclasses import dataclass
import math
import statistics
from typing import Any

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
except ImportError:
    IsolationForest = None


@dataclass
class LexicalFeatures:
    cleaned_domain: str
    subdomain: str
    base_domain: str
    subdomain_length: int
    shannon_entropy: float
    label_count: int
    digit_ratio: float
    transition_ratio: float
    unique_char_ratio: float


def extract_domain_parts(query_domain: str) -> tuple[str, str, str]:
    """Return (cleaned_domain, subdomain, base_domain) for a DNS query domain."""
    cleaned = (query_domain or "").strip().rstrip(".")
    if not cleaned:
        return "", "", ""

    labels = [label for label in cleaned.split(".") if label]
    if len(labels) <= 2:
        return cleaned, "", cleaned.lower()

    subdomain = ".".join(labels[:-2])
    base_domain = ".".join(labels[-2:]).lower()
    return cleaned, subdomain, base_domain


def calculate_shannon_entropy(text: str) -> float:
    """Calculate base-2 Shannon entropy (in bits) for a string. Returns 0.0 for empty input."""
    if not text:
        return 0.0

    length = len(text)
    counts = Counter(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    if abs(entropy) < 1e-12:
        return 0.0
    return round(entropy, 4)


def extract_lexical_features(query_domain: str) -> LexicalFeatures:
    """Compute lexical features for a single DNS query domain."""
    cleaned, subdomain, base_domain = extract_domain_parts(query_domain)
    sub_len = len(subdomain)
    entropy = calculate_shannon_entropy(subdomain)

    if sub_len == 0:
        return LexicalFeatures(
            cleaned_domain=cleaned,
            subdomain="",
            base_domain=base_domain,
            subdomain_length=0,
            shannon_entropy=0.0,
            label_count=0,
            digit_ratio=0.0,
            transition_ratio=0.0,
            unique_char_ratio=0.0,
        )

    labels = [lbl for lbl in subdomain.split(".") if lbl]
    alnum_chars = [ch for ch in subdomain if ch.isalnum()]
    alnum_len = len(alnum_chars)

    digit_count = sum(1 for ch in alnum_chars if ch.isdigit())
    digit_ratio = (digit_count / alnum_len) if alnum_len > 0 else 0.0

    # Count letter <-> digit transitions (encoded/random payloads switch frequently;
    # natural words like "signaler-pa.clients6" switch rarely).
    transitions = 0
    for idx in range(1, alnum_len):
        if alnum_chars[idx].isdigit() != alnum_chars[idx - 1].isdigit():
            transitions += 1
    transition_ratio = (transitions / max(1, alnum_len - 1)) if alnum_len > 1 else 0.0

    unique_char_ratio = len(set(subdomain)) / sub_len

    return LexicalFeatures(
        cleaned_domain=cleaned,
        subdomain=subdomain,
        base_domain=base_domain,
        subdomain_length=sub_len,
        shannon_entropy=entropy,
        label_count=len(labels),
        digit_ratio=round(digit_ratio, 4),
        transition_ratio=round(transition_ratio, 4),
        unique_char_ratio=round(unique_char_ratio, 4),
    )


def _robust_upper_z(
    value: float,
    reference_values: list[float],
    min_scale: float = 0.25,
) -> float:
    """
    Compute a one-sided (upper-tail) Modified Z-Score against a reference baseline.
    Uses Median + MAD (Iglewicz & Hoaglin 1993) with MeanAD fallback and a
    regularized minimum scale floor to prevent divide-by-near-zero inflation
    on small or low-variance samples.
    """
    if len(reference_values) < 2:
        return 0.0

    med = float(np.median(reference_values))
    diff = value - med
    if diff <= 0.0:
        return 0.0

    abs_devs = [abs(v - med) for v in reference_values]
    mad = float(np.median(abs_devs))
    if mad > 1e-9:
        scale = max(mad / 0.6745, min_scale)
    else:
        mean_ad = float(np.mean(abs_devs))
        scale = max(1.253314 * mean_ad, min_scale)

    return diff / scale


def _baseline_subset(values: list[float]) -> list[float]:
    """
    Select the lower bulk (up to the 65th percentile) of unique-domain values as
    the robust benign reference distribution so heavy attack bursts in small
    datasets do not contaminate the baseline.
    """
    if len(values) < 4:
        return list(values)
    sorted_vals = sorted(values)
    cutoff = max(3, int(math.ceil(len(sorted_vals) * 0.65)))
    return sorted_vals[:cutoff]


def _sigmoid(x: float) -> float:
    x = max(-20.0, min(20.0, x))
    return 1.0 / (1.0 + math.exp(-x))


def analyze_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Dynamically evaluate all logged DNS records using statistical + behavioral analysis.

    Each input record dict should contain:
      query_id, client_ip, query_domain, record_type, subdomain_length, shannon_entropy, timestamp

    Returns:
      {
        "results": [
          {
            "query_id": ...,
            "is_suspicious": bool,
            "anomaly_score": float (0.0 - 1.0),
            "detection_reasons": list[str],
          },
          ...
        ],
        "baseline": { ... dynamic baseline statistics ... },
      }
    """
    if not records:
        return {
            "results": [],
            "baseline": {
                "evaluated_records": 0,
                "unique_domains": 0,
                "unique_base_domains": 0,
                "median_entropy": 0.0,
                "median_subdomain_length": 0.0,
                "dynamic_score_cutoff": 0.5,
            },
        }

    # 1. Extract lexical features for every record
    enriched: list[tuple[dict[str, Any], LexicalFeatures]] = []
    for rec in records:
        lex = extract_lexical_features(rec.get("query_domain", ""))
        # Respect already-computed DB entropy/length if present, else use extracted values
        if rec.get("shannon_entropy") is not None:
            lex.shannon_entropy = float(rec["shannon_entropy"])
        if rec.get("subdomain_length") is not None:
            lex.subdomain_length = int(rec["subdomain_length"])
        enriched.append((rec, lex))

    # 2. Build deduplicated lexical reference distributions (by unique normalized domain)
    #    so repeated queries don't skew the statistical baseline.
    unique_lex_by_domain: dict[str, LexicalFeatures] = {}
    for _, lex in enriched:
        key = lex.cleaned_domain.lower()
        if key not in unique_lex_by_domain:
            unique_lex_by_domain[key] = lex

    unique_lex_list = list(unique_lex_by_domain.values())
    entropy_ref = _baseline_subset([f.shannon_entropy for f in unique_lex_list])
    length_ref = _baseline_subset([float(f.subdomain_length) for f in unique_lex_list])
    digit_ref = _baseline_subset([f.digit_ratio for f in unique_lex_list])
    transition_ref = _baseline_subset([f.transition_ratio for f in unique_lex_list])

    # 3. Build behavioral profiles across ALL logged records
    domain_subdomains: dict[str, set[str]] = defaultdict(set)
    domain_query_counts: dict[str, int] = defaultdict(int)
    domain_entropies: dict[str, list[float]] = defaultdict(list)
    domain_transitions: dict[str, list[float]] = defaultdict(list)
    domain_digits: dict[str, list[float]] = defaultdict(list)
    client_domain_subdomains: dict[tuple[str, str], set[str]] = defaultdict(set)
    record_type_counts: Counter = Counter()

    for rec, lex in enriched:
        base = lex.base_domain
        client_ip = str(rec.get("client_ip") or "")
        rec_type = str(rec.get("record_type") or "A").upper()
        record_type_counts[rec_type] += 1

        if base:
            domain_query_counts[base] += 1
            if lex.subdomain:
                sub_lower = lex.subdomain.lower()
                domain_subdomains[base].add(sub_lower)
                client_domain_subdomains[(client_ip, base)].add(sub_lower)
                domain_entropies[base].append(lex.shannon_entropy)
                domain_transitions[base].append(lex.transition_ratio)
                domain_digits[base].append(lex.digit_ratio)

    all_bases = list(domain_query_counts.keys())
    unique_sub_counts_per_base = [float(len(domain_subdomains[b])) for b in all_bases]
    base_churn_ref = _baseline_subset(unique_sub_counts_per_base)

    total_records = len(enriched)

    # 4. Optional unsupervised IsolationForest novelty score over unique domains
    #    (activates once enough unique domains exist for a meaningful density estimate)
    iso_novelty_by_domain: dict[str, float] = {}
    if IsolationForest is not None and len(unique_lex_list) >= 12:
        feature_rows = []
        domain_keys = []
        for dom_key, lex in unique_lex_by_domain.items():
            base = lex.base_domain
            u_subs = len(domain_subdomains.get(base, set()))
            q_cnt = max(1, domain_query_counts.get(base, 1))
            feature_rows.append(
                [
                    lex.shannon_entropy,
                    float(lex.subdomain_length),
                    lex.digit_ratio,
                    lex.transition_ratio,
                    float(u_subs),
                    u_subs / q_cnt,
                ]
            )
            domain_keys.append(dom_key)

        X = np.asarray(feature_rows, dtype=float)
        # Standardize robustly using medians/IQR before IsolationForest
        medians = np.median(X, axis=0)
        q75 = np.percentile(X, 75, axis=0)
        q25 = np.percentile(X, 25, axis=0)
        scales = np.where((q75 - q25) > 1e-6, q75 - q25, np.maximum(np.std(X, axis=0), 1.0))
        X_scaled = (X - medians) / scales

        model = IsolationForest(
            n_estimators=100,
            contamination="auto",
            random_state=42,
        )
        model.fit(X_scaled)
        # decision_function: negative => more anomalous; positive => more normal
        raw_scores = model.decision_function(X_scaled)
        for dom_key, raw in zip(domain_keys, raw_scores):
            iso_novelty_by_domain[dom_key] = max(0.0, float(-raw))

    # 5. Score every record dynamically by combining lexical + behavioral evidence
    scored_items: list[dict[str, Any]] = []
    for rec, lex in enriched:
        base = lex.base_domain
        client_ip = str(rec.get("client_ip") or "")
        rec_type = str(rec.get("record_type") or "A").upper()

        # Lexical upper Modified Z-scores relative to dynamic baseline
        z_entropy = _robust_upper_z(lex.shannon_entropy, entropy_ref, min_scale=0.65)
        z_length = _robust_upper_z(
            math.log1p(lex.subdomain_length),
            [math.log1p(v) for v in length_ref],
            min_scale=0.55,
        )
        z_digit = _robust_upper_z(lex.digit_ratio, digit_ref, min_scale=0.14)
        z_trans = _robust_upper_z(lex.transition_ratio, transition_ref, min_scale=0.14)

        # Cap extreme single-feature spikes so balanced evidence matters
        z_entropy_c = min(z_entropy, 6.0)
        z_length_c = min(z_length, 6.0)
        z_randomness_c = min(0.55 * z_trans + 0.45 * z_digit, 6.0)

        # Behavioral signals for the query's base domain & client
        unique_subs = len(domain_subdomains.get(base, set()))
        total_for_base = max(1, domain_query_counts.get(base, 1))
        diversity_ratio = unique_subs / total_for_base
        client_unique_subs = len(client_domain_subdomains.get((client_ip, base), set()))

        z_churn = (
            _robust_upper_z(float(unique_subs), base_churn_ref, min_scale=1.0)
            if unique_subs >= 2
            else 0.0
        )
        z_churn_c = min(z_churn, 6.0)

        # Base-domain aggregate randomness (catches shorter probes under a tunneling domain)
        dom_avg_trans = statistics.mean(domain_transitions[base]) if domain_transitions[base] else 0.0
        dom_avg_digit = statistics.mean(domain_digits[base]) if domain_digits[base] else 0.0
        z_dom_randomness = min(
            0.55 * _robust_upper_z(dom_avg_trans, transition_ref, min_scale=0.14)
            + 0.45 * _robust_upper_z(dom_avg_digit, digit_ref, min_scale=0.14),
            6.0,
        )

        # Empirical record-type rarity (only adds weight when lexical/behavioral signals exist)
        type_prob = record_type_counts[rec_type] / max(1, total_records)
        type_rarity = max(0.0, -math.log2(max(type_prob, 1e-6)) - 1.0)

        # Behavioral churn boost for subtle low-and-slow multi-subdomain tunneling:
        # triggers when a base domain has >=3 unique subdomains OR >=2 with random lexical patterns
        behavioral_churn_signal = 0.0
        if lex.subdomain and (unique_subs >= 3 or (unique_subs >= 2 and z_dom_randomness >= 1.5)):
            behavioral_churn_signal = (
                0.70 * z_churn_c * (0.4 + 0.6 * diversity_ratio)
                + 0.55 * z_dom_randomness
            )
            if client_unique_subs >= 3 and diversity_ratio >= 0.5:
                behavioral_churn_signal += math.log2(client_unique_subs)

        # Lexical signal: requires coherence between entropy/length and randomness
        # so benign English hostnames (e.g. signaler-pa.clients6.google.com) stay low.
        lexical_signal = (
            0.22 * z_entropy_c
            + 0.25 * z_length_c
            + 0.45 * z_randomness_c
            + 0.18 * math.sqrt(z_entropy_c * z_randomness_c)
            + 0.18 * math.sqrt(z_length_c * z_randomness_c)
        )

        # Unsupervised IsolationForest novelty contribution (only when directional risk exists)
        dom_key = lex.cleaned_domain.lower()
        iso_boost = 0.0
        if (lexical_signal + behavioral_churn_signal) > 0.5:
            iso_boost = 1.5 * iso_novelty_by_domain.get(dom_key, 0.0)

        # Subtle record-type rarity contribution (never triggers on its own)
        rarity_boost = 0.0
        if (lexical_signal + behavioral_churn_signal) >= 1.2:
            rarity_boost = min(0.6, 0.15 * type_rarity)

        raw_composite = lexical_signal + behavioral_churn_signal + iso_boost + rarity_boost
        anomaly_score = round(_sigmoid((raw_composite - 2.2) * 1.15), 4)

        # Build clear, human-readable explanations of which dynamic signals fired
        reasons: list[str] = []
        if z_entropy >= 2.0 and z_randomness_c >= 1.0:
            reasons.append(
                f"Entropy ({lex.shannon_entropy:.2f}) deviates +{z_entropy:.1f}σ above dynamic baseline"
            )
        if z_length >= 2.0:
            reasons.append(
                f"Subdomain length ({lex.subdomain_length}) deviates +{z_length:.1f}σ above dynamic baseline"
            )
        if z_randomness_c >= 1.8:
            reasons.append(
                f"Encoded/random character pattern (digits {lex.digit_ratio * 100:.0f}%, transitions {lex.transition_ratio * 100:.0f}%)"
            )
        if unique_subs >= 2 and (z_churn >= 1.5 or z_dom_randomness >= 1.5):
            reasons.append(
                f"Behavioral churn: {unique_subs} unique subdomains on '{base}' ({diversity_ratio * 100:.0f}% unique)"
            )
        if client_unique_subs >= 3:
            reasons.append(
                f"Client {client_ip} queried {client_unique_subs} distinct subdomains of '{base}'"
            )
        if iso_boost >= 0.15:
            reasons.append("Flagged as multi-dimensional outlier by Isolation Forest")

        scored_items.append(
            {
                "query_id": rec.get("query_id"),
                "raw_composite": raw_composite,
                "anomaly_score": anomaly_score,
                "reasons": reasons,
                "has_subdomain": bool(lex.subdomain),
            }
        )

    # 6. Dynamic decision boundary across the evaluated distribution
    #    Uses the lower-bulk baseline score distribution's robust upper fence,
    #    bounded softly inside the statistical significance band of the calibrated score.
    all_scores = [item["anomaly_score"] for item in scored_items]
    base_scores = _baseline_subset(all_scores)
    base_med = float(np.median(base_scores))
    base_q75 = float(np.percentile(base_scores, 75))
    base_q25 = float(np.percentile(base_scores, 25))
    base_iqr = base_q75 - base_q25
    tukey_fence = base_q75 + 1.5 * base_iqr

    # Dynamic cutoff adapts to the baseline spread while remaining meaningful on small or clean sets
    dynamic_cutoff = round(max(0.50, min(0.75, max(tukey_fence, base_med + 0.30))), 4)

    results = []
    for item in scored_items:
        is_suspicious = bool(
            item["has_subdomain"]
            and item["anomaly_score"] >= dynamic_cutoff
            and len(item["reasons"]) > 0
        )
        results.append(
            {
                "query_id": item["query_id"],
                "is_suspicious": is_suspicious,
                "anomaly_score": item["anomaly_score"],
                "detection_reasons": item["reasons"] if is_suspicious else [],
            }
        )

    baseline_summary = {
        "evaluated_records": total_records,
        "unique_domains": len(unique_lex_list),
        "unique_base_domains": len(all_bases),
        "median_entropy": round(float(np.median(entropy_ref)), 4),
        "median_subdomain_length": round(float(np.median(length_ref)), 2),
        "median_digit_ratio": round(float(np.median(digit_ref)), 4),
        "median_transition_ratio": round(float(np.median(transition_ref)), 4),
        "dynamic_score_cutoff": dynamic_cutoff,
        "isolation_forest_active": bool(IsolationForest is not None and len(unique_lex_list) >= 12),
    }

    return {
        "results": results,
        "baseline": baseline_summary,
    }
