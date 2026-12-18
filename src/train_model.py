import json
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
    accuracy_score,
)
from xgboost import XGBClassifier

INPUT_CSV = "data/features_dataset.csv"
MODEL_PATH = "models/phishing_classifier.joblib"
FEATURES_PATH = "models/feature_columns.json"

def main():
    df = pd.read_csv(INPUT_CSV)
    feature_cols = [c for c in df.columns if c != "label"]

    X = df[feature_cols]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    models = {
        "RandomForest": RandomForestClassifier(
            n_estimators=200,
            random_state=42,
            class_weight="balanced",
        ),
        "XGBoost": XGBClassifier(
            n_estimators=200,
            max_depth=5,
            learning_rate=0.1,
            eval_metric="logloss",
            random_state=42,
        ),
    }

    best_name = None
    best_model = None
    best_auc = -1.0

    for name, model in models.items():
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        proba = model.predict_proba(X_test)[:, 1]

        acc = accuracy_score(y_test, preds)
        auc = roc_auc_score(y_test, proba)
        cm = confusion_matrix(y_test, preds)

        print(f"\n================ {name} ================")
        print(f"Accuracy: {acc:.4f}")
        print(f"ROC-AUC:  {auc:.4f}")
        print("Confusion Matrix:")
        print(cm)
        print("\nClassification Report:")
        print(classification_report(y_test, preds, digits=4))

        if auc > best_auc:
            best_auc = auc
            best_name = name
            best_model = model

    joblib.dump(best_model, MODEL_PATH)
    with open(FEATURES_PATH, "w") as f:
        json.dump(feature_cols, f, indent=2)

    print(f"\nSaved best model: {best_name} (ROC-AUC: {best_auc:.4f})")
    print(f"Model path: {MODEL_PATH}")
    print(f"Feature columns saved to: {FEATURES_PATH}")

if __name__ == "__main__":
    main()
