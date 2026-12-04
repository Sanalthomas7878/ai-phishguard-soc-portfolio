"""Training and evaluation pipeline for PhishGuard using the PhiUSIIL dataset.

Trains and compares multiple binary classifiers (Logistic Regression baseline,
Random Forest, and HistGradientBoosting) using domain-grouped splits to prevent
data leakage across URLs sharing the same domain. Excludes raw identifiers and
target-leaked features (such as URLSimilarityIndex).

Artifacts written to the backend directory:
- model.joblib: Best full-feature pipeline (49 URL + page/DOM numeric features).
- url_model.joblib: Best URL-only lexical pipeline (19 URL-derived features).
- model_metadata.json: Dataset summary, CV comparisons, holdout test metrics,
  confusion matrices, and top feature importances.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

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

RANDOM_STATE = 42
TARGET_COL = "label"
GROUP_COL = "Domain"
DEDUP_COL = "URL"

# Raw string / identifier columns not suitable as direct tabular features.
IDENTIFIER_COLS = ("FILENAME", "URL", "Domain", "TLD", "Title")

# URLSimilarityIndex is 100.0 for 100% of legitimate rows in PhiUSIIL,
# representing a dataset-construction target leak.
LEAKAGE_COLS = ("URLSimilarityIndex",)

# Purely URL-lexical numeric features present in the PhiUSIIL schema.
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

    # Drop rows missing target or group identifier, if any exist.
    df = raw_df.dropna(subset=[TARGET_COL, DEDUP_COL, GROUP_COL]).copy()
    df[TARGET_COL] = df[TARGET_COL].astype(int)

    unique_labels = sorted(df[TARGET_COL].unique().tolist())
    if unique_labels != [0, 1]:
        raise ValueError(f"Expected binary labels [0, 1], found {unique_labels}")

    # Replace +/-inf in numeric features with NaN so the pipeline imputer handles them.
    numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
    inf_count = int(np.isinf(df[numeric_cols].to_numpy()).sum())
    if inf_count > 0:
        df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan)

    # Deduplicate exact URLs to avoid train/test memorization leakage.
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

    # Holdout split grouped by Domain to prevent domain-level leakage.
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

    for name, _ in candidates.items():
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
            f"F1={cv_results[name]['cv_f1_macro_mean']:.5f}±{cv_results[name]['cv_f1_macro_std']:.5f} | "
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

    # Evaluate both train (overfitting check) and untouched holdout test set.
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
        description="Train PhishGuard ML models on PhiUSIIL_Phishing_URL_Dataset.csv."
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

    excluded_cols = set(IDENTIFIER_COLS) | set(LEAKAGE_COLS) | {TARGET_COL}
    full_feature_cols = [
        col
        for col in df.select_dtypes(include=[np.number]).columns
        if col not in excluded_cols
    ]

    missing_url_cols = [c for c in URL_LEXICAL_COLS if c not in df.columns]
    if missing_url_cols:
        raise ValueError(f"Dataset missing expected URL columns: {missing_url_cols}")

    full_pipeline, full_report = train_and_evaluate_track(
        df,
        feature_cols=full_feature_cols,
        track_name="full_non_leaked",
        cv_folds=args.cv_folds,
    )
    url_pipeline, url_report = train_and_evaluate_track(
        df,
        feature_cols=URL_LEXICAL_COLS,
        track_name="url_lexical_only",
        cv_folds=args.cv_folds,
    )

    full_model_path = output_dir / "model.joblib"
    url_model_path = output_dir / "url_model.joblib"
    metadata_path = output_dir / "model_metadata.json"

    joblib.dump(full_pipeline, full_model_path, compress=3)
    joblib.dump(url_pipeline, url_model_path, compress=3)

    metadata = {
        "dataset": args.dataset.name,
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

