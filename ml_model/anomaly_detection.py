
import numpy as np
from sklearn.ensemble import IsolationForest
import joblib
from pathlib import Path

MODEL_PATH = Path(__file__).with_name("anomaly_model.pkl")


def train_model():

    normal_data = np.array([
        [0, 9, 2],
        [0, 10, 3],
        [1, 11, 4],
        [0, 14, 2],
        [1, 15, 5],
        [0, 16, 3],
        [1, 10, 4],
        [0, 12, 2],
        [1, 13, 3],
        [0, 17, 4],
        [0, 9, 3],
        [1, 14, 4]
    ])

    model = IsolationForest(
        contamination=0.15,
        random_state=42
    )

    model.fit(normal_data)

    joblib.dump(model, MODEL_PATH)

    print("AI model trained successfully!")

    return model


def detect_activity(
    failed_attempts,
    login_hour,
    requests_per_minute
):

    if not MODEL_PATH.exists():
        train_model()

    model = joblib.load(MODEL_PATH)

    activity = np.array([[
        failed_attempts,
        login_hour,
        requests_per_minute
    ]])

    prediction = model.predict(activity)

    if prediction[0] == -1:
        return "Unusual Activity"

    return "Normal Activity"


if __name__ == "__main__":

    train_model()

    result = detect_activity(
        failed_attempts=0,
        login_hour=10,
        requests_per_minute=3
    )

    print("Detection Result:", result)

    suspicious_result = detect_activity(
        failed_attempts=8,
        login_hour=2,
        requests_per_minute=50
    )

    print("Suspicious Test:", suspicious_result)
