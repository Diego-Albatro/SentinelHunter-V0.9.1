import os
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

MODEL_PATH = "sentinel_ml_model.pkl"


def extract_features(vuln):
    """
    Convert vulnerability dict into ML features
    """
    severity_map = {
        "Low": 1,
        "Medium": 2,
        "High": 3,
        "Critical": 4
    }

    return [
        severity_map.get(vuln["severity"], 1),
        vuln.get("confidence", 50),
        vuln.get("base_score", 0),
        len(vuln.get("type", "")),
    ]


def train_model(vulnerabilities):

    if len(vulnerabilities) < 10:
        print("[!] Not enough data to train model.")
        return False

    X = []
    y = []

    for vuln in vulnerabilities:
        X.append(extract_features(vuln))

        # Label logic:
        # 1 = True Positive
        # 0 = False Positive
        label = 1 if vuln.get("confidence", 50) >= 60 else 0
        y.append(label)

    X = np.array(X)
    y = np.array(y)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.3, random_state=42
    )

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=5,
        random_state=42
    )

    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)

    print(f"[+] Model trained. Accuracy: {acc:.2f}")

    joblib.dump(model, MODEL_PATH)
    return True


def load_model():
    if not os.path.exists(MODEL_PATH):
        return None
    return joblib.load(MODEL_PATH)


def predict_confidence(vuln):

    model = load_model()
    if not model:
        return vuln.get("confidence", 50)

    features = np.array([extract_features(vuln)])
    prediction = model.predict(features)[0]

    # Adjust confidence
    if prediction == 1:
        return min(100, vuln.get("confidence", 50) + 10)
    else:
        return max(10, vuln.get("confidence", 50) - 20)
