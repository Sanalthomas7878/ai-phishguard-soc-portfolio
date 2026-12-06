"""Training and evaluation pipeline for PhishGuard using PhiUSIIL + Tranco Top 100K.

Trains and compares multiple binary classifiers (Logistic Regression baseline,
Random Forest, and HistGradientBoosting) using domain-grouped splits to prevent
data leakage across URLs sharing the same domain:
1. Full-feature track (`model.joblib`): 49 non-leaked PhiUSIIL numeric features
   (excludes identifiers and target-leaked URLSimilarityIndex).
2. URL-lexical track (`url_model.joblib`): 19 URL-lexical features computed via
   a unified Python extractor (`extract_url_lexical_features`), using Tranco
   Top 100,000 genuine domains (with realistic root, www, subdomain, and path
   variations) as the legitimate class (1) against PhiUSIIL phishing URLs (0).

Artifacts written to the backend directory:
- model.joblib
- url_model.joblib
- model_metadata.json
"""

from __future__ import annotations

import argparse
import json
import random
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from tranco import Tranco

RANDOM_STATE = 42
TARGET_COL = "label"
GROUP_COL = "Domain"
DEDUP_COL = "URL"

IDENTIFIER_COLS = ("FILENAME", "URL", "Domain", "TLD", "Title")
LEAKAGE_COLS = ("URLSimilarityIndex",)

URL_LEXICAL_COLS = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",
    "CharContinuationRate",
]

LABEL_MAPPING = {"0": "phishing", "1": "legitimate"}

# Fallback genuine domains used only if Tranco cache/network fetch is unavailable.
FALLBACK_GENUINE_DOMAINS = [
    "google.com",
    "youtube.com",
    "github.com",
    "microsoft.com",
    "linkedin.com",
    "apple.com",
    "amazon.com",
    "amazon.in",
    "wikipedia.org",
    "cloudflare.com",
    "python.org",
    "stackoverflow.com",
    "paypal.com",
    "hdfcbank.com",
    "icicibank.com",
    "sbi.co.in",
    "onlinesbi.sbi",
    "axisbank.com",
    "kotak.com",
    "flipkart.com",
    "razorpay.com",
    "zoho.com",
    "freshworks.com",
    "mozilla.org",
    "ubuntu.com",
    "reddit.com",
    "netflix.com",
    "openai.com",
    "anthropic.com",
]

LEGIT_PATH_TEMPLATES = (
    "https://{d}",
    "https://www.{d}",
    "https://www.{d}/about",
    "https://{d}/login",
    "https://docs.{d}/getting-started",
    "https://docs.{d}/3/library/json.html",
    "https://app.{d}/dashboard",
    "https://m.{d}/watch?v=overview",
    "https://www.{d}/products/overview",
    "https://{d}/search?q=docs&page=2",
    "https://{d}/blog/posts/intro-guide",
    "https://{d}/en-us/support/articles/1042",
    "https://portal.{d}/account/settings",
    "https://{d}/menu",
)


def extract_url_lexical_features(url: str) -> dict[str, float]:
    """Extract the 19 URL_LEXICAL_COLS features deterministically from any URL."""
    s = str(url).strip()
    parsed = urlparse(s if "://" in s else f"http://{s}")
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()

    body = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)
    body_no_www = re.sub(r"^www\.", "", body, flags=re.IGNORECASE)

    url_len = max(len(s) - 1, 1)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    is_ip = int(bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host)))
    num_subdomains = max(host.count(".") - 1, 0) if host else 0

    obfuscated_matches = re.findall(r"%[0-9a-fA-F]{2}", s)
    num_obfuscated = len(obfuscated_matches) * 3
    has_obfuscation = int(num_obfuscated > 0)

    is_root_only = not (parsed.path and parsed.path != "/") and not parsed.query
    dot_offset = 1 if ("." in body_no_www and is_root_only) else 0
    num_letters = max(sum(c.isalpha() for c in body_no_www) - dot_offset, 0)
    num_digits = sum(c.isdigit() for c in body_no_www)

    num_equals = s.count("=")
    num_qmark = s.count("?")
    num_amp = s.count("&")
    num_other_special = sum(
        1 for c in body_no_www if not c.isalnum() and c not in ("=", "?", "&")
    )
    total_special = num_equals + num_qmark + num_amp + num_other_special

    base_host = host.rsplit(".", 1)[0] if "." in host else host
    base_no_www = re.sub(r"^www\.", "", base_host, flags=re.IGNORECASE)
    max_alpha = max(
        (len(m.group(0)) for m in re.finditer(r"[A-Za-z]+", base_no_www)), default=0
    )
    max_digit = max(
        (len(m.group(0)) for m in re.finditer(r"[0-9]+", base_no_www)), default=0
    )
    max_spec = max(
        (len(m.group(0)) for m in re.finditer(r"[^A-Za-z0-9]+", base_no_www)), default=0
    )
    ccr = min((max_alpha + max_digit + max_spec) / max(len(base_no_www), 1), 1.0)

    return {
        "URLLength": float(url_len),
        "DomainLength": float(len(host)),
        "IsDomainIP": float(is_ip),
        "TLDLength": float(len(tld)),
        "NoOfSubDomain": float(num_subdomains),
        "HasObfuscation": float(has_obfuscation),
        "NoOfObfuscatedChar": float(num_obfuscated),
        "ObfuscationRatio": round(num_obfuscated / url_len, 6),
        "NoOfLettersInURL": float(num_letters),
        "LetterRatioInURL": round(num_letters / url_len, 6),
        "NoOfDegitsInURL": float(num_digits),
        "DegitRatioInURL": round(num_digits / url_len, 6),
        "NoOfEqualsInURL": float(num_equals),
        "NoOfQMarkInURL": float(num_qmark),
        "NoOfAmpersandInURL": float(num_amp),
        "NoOfOtherSpecialCharsInURL": float(num_other_special),
        "SpacialCharRatioInURL": round(total_special / url_len, 6),
        "IsHTTPS": float(int(scheme == "https")),
        "CharContinuationRate": round(ccr, 6),
    }


def fetch_tranco_domains(limit: int = 100_000) -> tuple[list[str], str]:
    """Load Tranco Top N genuine domains with cache, falling back offline if needed."""
    try:
        top_domains = Tranco(cache=True).list().top(limit)
        cleaned = [str(d).strip().lower() for d in top_domains if str(d).strip()]
        if cleaned:
            return cleaned, "tranco_top_100k"
    except Exception as exc:
        print(f"Warning: Tranco fetch failed ({exc}); using fallback domain list.")
    return list(FALLBACK_GENUINE_DOMAINS), "fallback_embedded"


def load_and_clean_dataset(csv_path: Path) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load the PhiUSIIL CSV, validate schema/nulls, and deduplicate by URL."""
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset not found at: {csv_path}")

    raw_df = pd.read_csv(csv_path)
    if TARGET_COL not in raw_df.columns:
        raise ValueError(f"Expected target column '{TARGET_COL}' in dataset.")

    raw_rows = len(raw_df)
    missing_counts = {
        col: int(cnt) for col, cnt in raw_df.isnull().sum().items() if cnt > 0
    }

    df = raw_df.dropna(subset=[TARGET_COL, DEDUP_COL, GROUP_COL]).copy()
    df[TARGET_COL] = df[TARGET_COL].astype(int)

    unique_labels = sorted(df[TARGET_COL].unique().tolist())
    if unique_labels != [0, 1]:
        raise ValueError(f"Expected binary labels [0, 1], found {unique_labels}")

    numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    inf_count = int(np.isinf(df[numeric_cols].to_numpy()).sum())
    if inf_count > 0:
        df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan)

    df = df.drop_duplicates(subset=[DEDUP_COL], keep="first").reset_index(drop=True)
    dedup_removed = raw_rows - len(df)

    stats = {
        "raw_rows": raw_rows,
        "clean_rows": len(df),
        "duplicate_urls_removed": dedup_removed,
        "raw_columns": raw_df.shape[1],
        "missing_values_in_raw": missing_counts,
        "infinite_values_replaced": inf_count,
        "class_distribution": {
            LABEL_MAPPING[str(k)]: int(v)
            for k, v in df[TARGET_COL].value_counts().sort_index().items()
        },
        "unique_domains": int(df[GROUP_COL].nunique()),
    }
    return df, stats


def build_tranco_url_dataset(
    phish_df: pd.DataFrame, tranco_domains: list[str]
) -> pd.DataFrame:
    """Build URL-lexical dataframe: PhiUSIIL phishing (0) vs Tranco genuine URLs (1)."""
    rng = random.Random(RANDOM_STATE)
    phishing_sub = phish_df[phish_df[TARGET_COL] == 0][[DEDUP_COL, GROUP_COL, TARGET_COL]].copy()

    # Sample up to ~100k legitimate URLs across Tranco domains with realistic paths.
    target_legit = min(len(phishing_sub), len(tranco_domains))
    if len(tranco_domains) < target_legit:
        sampled_domains = [
            tranco_domains[i % len(tranco_domains)] for i in range(target_legit)
        ]
    else:
        sampled_domains = tranco_domains[:target_legit]

    legit_urls: list[str] = []
    legit_domains: list[str] = []
    for idx, dom in enumerate(sampled_domains):
        template = LEGIT_PATH_TEMPLATES[idx % len(LEGIT_PATH_TEMPLATES)]
        if idx >= 10000 and idx % 7 == 0:
            # Also include varied realistic multi-segment paths.
            slug = rng.choice(["news", "blog", "pricing", "support", "catalog", "status"])
            url = f"https://{dom}/{slug}/item-{idx % 97}"
        else:
            url = template.format(d=dom)
        legit_urls.append(url)
        legit_domains.append(dom)

    legit_df = pd.DataFrame(
        {
            DEDUP_COL: legit_urls,
            GROUP_COL: legit_domains,
            TARGET_COL: 1,
        }
    )

    combined = pd.concat([phishing_sub, legit_df], ignore_index=True)
    combined = combined.drop_duplicates(subset=[DEDUP_COL], keep="first").reset_index(
        drop=True
    )

    feat_records = [extract_url_lexical_features(u) for u in combined[DEDUP_COL]]
    feat_df = pd.DataFrame(feat_records, columns=URL_LEXICAL_COLS)
    feat_df[GROUP_COL] = combined[GROUP_COL].values
    feat_df[TARGET_COL] = combined[TARGET_COL].values
    return feat_df


def build_candidate_pipelines(random_state: int = RANDOM_STATE) -> dict[str, Pipeline]:
    """Create candidate sklearn classification pipelines."""
    return {
        "LogisticRegression": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                (
                    "classifier",
                    LogisticRegression(max_iter=1000, random_state=random_state),
                ),
            ]
        ),
        "RandomForest": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "classifier",
                    RandomForestClassifier(
                        n_estimators=150,
                        random_state=random_state,
                        n_jobs=-1,
                    ),
                ),
            ]
        ),
        "HistGradientBoosting": Pipeline(
            [
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "classifier",
                    HistGradientBoostingClassifier(random_state=random_state),
                ),
            ]
        ),
    }


def compute_classification_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray
) -> dict[str, Any]:
    """Compute binary and phishing-focused evaluation metrics."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro")), 6),
        "f1_weighted": round(float(f1_score(y_true, y_pred, average="weighted")), 6),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 6),
        "pr_auc_legitimate": round(float(average_precision_score(y_true, y_prob)), 6),
        "pr_auc_phishing": round(
            float(average_precision_score(1 - y_true, 1.0 - y_prob)), 6
        ),
        "phishing_precision": round(
            float(precision_score(y_true, y_pred, pos_label=0)), 6
        ),
        "phishing_recall": round(float(recall_score(y_true, y_pred, pos_label=0)), 6),
        "phishing_f1": round(float(f1_score(y_true, y_pred, pos_label=0)), 6),
        "legitimate_precision": round(
            float(precision_score(y_true, y_pred, pos_label=1)), 6
        ),
        "legitimate_recall": round(float(recall_score(y_true, y_pred, pos_label=1)), 6),
        "confusion_matrix": {
            "tn_phishing_correct": int(tn),
            "fp_phishing_as_legit": int(fp),
            "fn_legit_as_phishing": int(fn),
            "tp_legit_correct": int(tp),
        },
    }


def extract_top_features(
    pipeline: Pipeline,
    X_test: pd.DataFrame,
    y_test: pd.Series,
    feature_cols: list[str],
    top_n: int = 15,
) -> list[dict[str, float | str]]:
    """Extract top feature importances from tree models or permutation importance."""
    clf = pipeline.named_steps["classifier"]
    if hasattr(clf, "feature_importances_"):
        importances = clf.feature_importances_
    else:
        sample_size = min(10000, len(X_test))
        X_sample = X_test.iloc[:sample_size]
        y_sample = y_test.iloc[:sample_size]
        perm = permutation_importance(
            pipeline,
            X_sample,
            y_sample,
            n_repeats=5,
            random_state=RANDOM_STATE,
            scoring="f1_macro",
            n_jobs=-1,
        )
        importances = perm.importances_mean

    ranked = sorted(
        zip(feature_cols, importances), key=lambda item: float(item[1]), reverse=True
    )
    return [
        {"feature": name, "importance": round(float(score), 6)}
        for name, score in ranked[:top_n]
    ]


def train_and_evaluate_track(
    df: pd.DataFrame,
    feature_cols: list[str],
    track_name: str,
    cv_folds: int = 3,
    test_size: float = 0.2,
) -> tuple[Pipeline, dict[str, Any]]:
    """Split by Domain, cross-validate candidates, select best, and evaluate holdout."""
    print(f"\n=== Training Track: {track_name} ({len(feature_cols)} features) ===")

    gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=RANDOM_STATE)
    train_idx, test_idx = next(gss.split(df, df[TARGET_COL], groups=df[GROUP_COL]))

    X_train = df.iloc[train_idx][feature_cols]
    y_train = df.iloc[train_idx][TARGET_COL]
    groups_train = df.iloc[train_idx][GROUP_COL]

    X_test = df.iloc[test_idx][feature_cols]
    y_test = df.iloc[test_idx][TARGET_COL]

    cv = StratifiedGroupKFold(n_splits=cv_folds)
    candidates = build_candidate_pipelines(RANDOM_STATE)
    cv_results: dict[str, dict[str, float]] = {}

    for name in candidates:
        fold_f1: list[float] = []
        fold_acc: list[float] = []
        fold_auc: list[float] = []
        t0 = time.perf_counter()

        for tr_i, val_i in cv.split(X_train, y_train, groups=groups_train):
            pipe = build_candidate_pipelines(RANDOM_STATE)[name]
            pipe.fit(X_train.iloc[tr_i], y_train.iloc[tr_i])
            val_pred = pipe.predict(X_train.iloc[val_i])
            val_prob = pipe.predict_proba(X_train.iloc[val_i])[:, 1]
            fold_f1.append(f1_score(y_train.iloc[val_i], val_pred, average="macro"))
            fold_acc.append(accuracy_score(y_train.iloc[val_i], val_pred))
            fold_auc.append(roc_auc_score(y_train.iloc[val_i], val_prob))

        elapsed = time.perf_counter() - t0
        cv_results[name] = {
            "cv_f1_macro_mean": round(float(np.mean(fold_f1)), 6),
            "cv_f1_macro_std": round(float(np.std(fold_f1)), 6),
            "cv_accuracy_mean": round(float(np.mean(fold_acc)), 6),
            "cv_roc_auc_mean": round(float(np.mean(fold_auc)), 6),
            "cv_seconds": round(elapsed, 2),
        }
        print(
            f"  [CV {cv_folds}-fold] {name:20s} | "
            f"F1={cv_results[name]['cv_f1_macro_mean']:.5f}+-{cv_results[name]['cv_f1_macro_std']:.5f} | "
            f"AUC={cv_results[name]['cv_roc_auc_mean']:.5f} | {elapsed:.2f}s"
        )

    best_name = max(
        cv_results,
        key=lambda k: (cv_results[k]["cv_f1_macro_mean"], cv_results[k]["cv_roc_auc_mean"]),
    )
    best_pipeline = build_candidate_pipelines(RANDOM_STATE)[best_name]

    t_fit = time.perf_counter()
    best_pipeline.fit(X_train, y_train)
    fit_seconds = time.perf_counter() - t_fit

    train_pred = best_pipeline.predict(X_train)
    train_acc = float(accuracy_score(y_train, train_pred))
    train_f1 = float(f1_score(y_train, train_pred, average="macro"))

    test_pred = best_pipeline.predict(X_test)
    test_prob = best_pipeline.predict_proba(X_test)[:, 1]
    holdout_metrics = compute_classification_metrics(
        y_test.to_numpy(), test_pred, test_prob
    )
    top_features = extract_top_features(best_pipeline, X_test, y_test, feature_cols)

    print(
        f"  [Selected] {best_name} (fit={fit_seconds:.2f}s) | "
        f"Train F1={train_f1:.5f} | Holdout F1={holdout_metrics['f1_macro']:.5f} | "
        f"Acc={holdout_metrics['accuracy']:.5f} | AUC={holdout_metrics['roc_auc']:.5f} | "
        f"Phishing Recall={holdout_metrics['phishing_recall']:.5f}"
    )

    report = {
        "track": track_name,
        "selected_model": best_name,
        "num_features": len(feature_cols),
        "features": feature_cols,
        "split": {
            "method": "GroupShuffleSplit(group=Domain)",
            "train_rows": len(X_train),
            "test_rows": len(X_test),
            "train_phishing_ratio": round(float((y_train == 0).mean()), 6),
            "test_phishing_ratio": round(float((y_test == 0).mean()), 6),
        },
        "cv_comparison": cv_results,
        "train_accuracy": round(train_acc, 6),
        "train_f1_macro": round(train_f1, 6),
        "fit_seconds": round(fit_seconds, 2),
        "holdout_metrics": holdout_metrics,
        "top_features": top_features,
    }
    return best_pipeline, report


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments with defaults anchored to this script's directory."""
    backend_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Train PhishGuard ML models on PhiUSIIL + Tranco Top 100K."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=backend_dir / "PhiUSIIL_Phishing_URL_Dataset.csv",
        help="Path to PhiUSIIL_Phishing_URL_Dataset.csv",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=backend_dir,
        help="Directory where model artifacts and metadata JSON will be saved.",
    )
    parser.add_argument(
        "--cv-folds",
        type=int,
        default=3,
        help="Number of StratifiedGroupKFold splits for model selection.",
    )
    return parser.parse_args()


def main() -> None:
    """Run full training, validation, and artifact persistence."""
    args = parse_args()
    output_dir: Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loading dataset from {args.dataset} ...")
    df, dataset_stats = load_and_clean_dataset(args.dataset)
    print(
        f"Loaded {dataset_stats['raw_rows']:,} rows; "
        f"removed {dataset_stats['duplicate_urls_removed']:,} duplicate URLs; "
        f"clean rows={dataset_stats['clean_rows']:,} "
        f"(domains={dataset_stats['unique_domains']:,})."
    )

    tranco_domains, tranco_source = fetch_tranco_domains(100_000)
    print(f"Loaded {len(tranco_domains):,} genuine domains ({tranco_source}).")

    excluded_cols = set(IDENTIFIER_COLS) | set(LEAKAGE_COLS) | {TARGET_COL}
    full_feature_cols = [
        col
        for col in df.select_dtypes(include=[np.number]).columns
        if col not in excluded_cols
    ]

    full_pipeline, full_report = train_and_evaluate_track(
        df,
        feature_cols=full_feature_cols,
        track_name="full_non_leaked",
        cv_folds=args.cv_folds,
    )

    url_df = build_tranco_url_dataset(df, tranco_domains)
    url_pipeline, url_report = train_and_evaluate_track(
        url_df,
        feature_cols=URL_LEXICAL_COLS,
        track_name="tranco_url_lexical",
        cv_folds=args.cv_folds,
    )

    full_model_path = output_dir / "model.joblib"
    url_model_path = output_dir / "url_model.joblib"
    metadata_path = output_dir / "model_metadata.json"

    joblib.dump(full_pipeline, full_model_path, compress=3)
    joblib.dump(url_pipeline, url_model_path, compress=3)

    metadata = {
        "dataset": args.dataset.name,
        "tranco_source": tranco_source,
        "tranco_domain_count": len(tranco_domains),
        "label_mapping": LABEL_MAPPING,
        "excluded_identifier_columns": list(IDENTIFIER_COLS),
        "excluded_leakage_columns": list(LEAKAGE_COLS),
        "dataset_stats": dataset_stats,
        "models": {
            "model.joblib": full_report,
            "url_model.joblib": url_report,
        },
    }
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print("\nSaved artifacts:")
    print(f"  - {full_model_path} ({full_model_path.stat().st_size / 1024:.1f} KB)")
    print(f"  - {url_model_path} ({url_model_path.stat().st_size / 1024:.1f} KB)")
    print(f"  - {metadata_path}")


if __name__ == "__main__":
    main()
