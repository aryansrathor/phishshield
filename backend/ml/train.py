import csv
from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from backend.features.ml_features import FEATURE_NAMES, features_to_vector

DATA_PATH = Path("data/urls.csv")
MODEL_PATH = Path("backend/ml/model.joblib")


def load_dataset(path: Path) -> tuple[list[list[float]], list[int]]:
    X: list[list[float]] = []
    y: list[int] = []
    with path.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            X.append(features_to_vector(row["url"]))
            y.append(int(row["label"]))
    return X, y


def main() -> None:
    if not DATA_PATH.exists():
        raise FileNotFoundError("Run 'python -m backend.ml.collect_data' first!")

    X, y = load_dataset(DATA_PATH)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=12,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    print("\n=== Test Set Classification Report (0=Safe, 1=Phishing) ===")
    print(classification_report(y_test, y_pred, digits=4))

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    print(f"Confusion Matrix -> TN={tn}, FP={fp}, FN={fn}, TP={tp}")
    print(f"False Positive Rate (safe sites wrongly flagged): {fpr:.2%}")

    print("\n=== Top Feature Importances ===")
    ranked = sorted(
        zip(FEATURE_NAMES, model.feature_importances_),
        key=lambda item: item[1],
        reverse=True,
    )
    for name, importance in ranked[:7]:
        print(f"  {name:26s} {importance:.4f}")

    joblib.dump(model, MODEL_PATH)
    print(f"\nSaved trained model to {MODEL_PATH}")


if __name__ == "__main__":
    main()
