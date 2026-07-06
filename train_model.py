# train_model.py


import pandas as pd
import numpy as np
import joblib
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

DATA_PATH = "data/Train_data.csv"
MODEL_OUT = "models/rf_model.pkl"
COLUMNS_OUT = "models/feature_columns.pkl"
ENCODERS_OUT = "models/encoders.pkl"

DROP_COLS = ["num_outbound_cmds"]

CATEGORICAL = ["protocol_type", "service", "flag"]


def main():
    print("Loading data...")
    df = pd.read_csv(DATA_PATH)

    # Drop redundant column if present
    for c in DROP_COLS:
        if c in df.columns:
            df = df.drop(columns=[c])

    # Map to a clean binary label: 0 = normal, 1 = attack.
    y = (df["class"] != "normal").astype(int)
    X = df.drop(columns=["class"])

    encoders = {}
    for col in CATEGORICAL:
        le = LabelEncoder()
        X[col] = le.fit_transform(X[col].astype(str))
        encoders[col] = le

    feature_columns = list(X.columns)

    X_tr, X_val, y_tr, y_val = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )

    print("Training Random Forest...")
    model = RandomForestClassifier(
        n_estimators=100, random_state=42, n_jobs=-1
    )
    model.fit(X_tr, y_tr)

    # --- Evaluate ---
    preds = model.predict(X_val)
    acc = accuracy_score(y_val, preds)
    print(f"\nValidation accuracy: {acc:.4f}\n")
    print("Confusion matrix (rows=true, cols=pred) [normal, attack]:")
    print(confusion_matrix(y_val, preds))
    print("\nClassification report:")
    print(classification_report(y_val, preds, target_names=["normal", "attack"]))

    joblib.dump(model, MODEL_OUT)
    joblib.dump(feature_columns, COLUMNS_OUT)
    joblib.dump(encoders, ENCODERS_OUT)
    print(f"Saved model     -> {MODEL_OUT}")
    print(f"Saved columns   -> {COLUMNS_OUT}")
    print(f"Saved encoders  -> {ENCODERS_OUT}")


if __name__ == "__main__":
    main()
