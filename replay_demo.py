# replay_demo.py


import time
import joblib
import pandas as pd

MODEL = "models/rf_model.pkl"
COLS = "models/feature_columns.pkl"
ENC = "models/encoders.pkl"
DATA = "data/Test_data.csv"

model = joblib.load(MODEL)
feature_columns = joblib.load(COLS)
encoders = joblib.load(ENC)


def predict_row(row):
    r = row.copy()
    for col in ["protocol_type", "service", "flag"]:
        le = encoders[col]
        val = str(r[col])
        r[col] = le.transform([val])[0] if val in le.classes_ else 0
    X = pd.DataFrame([r])[feature_columns]
    pred = model.predict(X)[0]
    conf = model.predict_proba(X)[0].max()
    return int(pred), float(conf)


def main():
    df = pd.read_csv(DATA)
    if "num_outbound_cmds" in df.columns:
        df = df.drop(columns=["num_outbound_cmds"])

    print("=" * 60)
    print("  Sentinel — CSV Replay Demo (no capture required)")
    print("=" * 60)

    sample = df.sample(20, random_state=1).reset_index(drop=True)
    attacks = 0
    for i, row in sample.iterrows():
        pred, conf = predict_row(row.to_dict())
        verdict = "ATTACK" if pred == 1 else "NORMAL"
        if pred == 1:
            attacks += 1
        marker = "!!" if pred == 1 else "  "
        print(f"{marker} conn {i+1:02d}  proto={row['protocol_type']:<4} "
              f"service={str(row['service'])[:8]:<8} flag={row['flag']:<4} "
              f"-> {verdict}  ({conf*100:.1f}%)")
        time.sleep(0.3)

    print("-" * 60)
    print(f"Processed {len(sample)} connections | {attacks} flagged as attacks")


if __name__ == "__main__":
    main()
