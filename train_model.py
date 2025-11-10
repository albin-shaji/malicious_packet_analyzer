# train_model.py (Enhanced Version)
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib

# ---- Step 1: Generate Realistic Synthetic Data ----
np.random.seed(42)
num_samples = 2000

# Generate benign traffic (70%)
benign_pkt_count = np.random.randint(20, 400, int(num_samples * 0.7))
benign_byte_count = np.random.randint(1000, 40000, int(num_samples * 0.7))
benign_avg_pkt = benign_byte_count / benign_pkt_count
benign_label = np.zeros(int(num_samples * 0.7))

# Generate malicious traffic (30%)
malicious_pkt_count = np.random.randint(300, 1200, int(num_samples * 0.3))
malicious_byte_count = np.random.randint(20000, 150000, int(num_samples * 0.3))
malicious_avg_pkt = malicious_byte_count / malicious_pkt_count
malicious_label = np.ones(int(num_samples * 0.3))

# Combine datasets
pkt_count = np.concatenate([benign_pkt_count, malicious_pkt_count])
byte_count = np.concatenate([benign_byte_count, malicious_byte_count])
avg_pkt_size = np.concatenate([benign_avg_pkt, malicious_avg_pkt])
labels = np.concatenate([benign_label, malicious_label])

# Create DataFrame
df = pd.DataFrame({
    "pkt_count": pkt_count,
    "byte_count": byte_count,
    "avg_pkt_size": avg_pkt_size,
    "label": labels
})

# ---- Step 2: Split and Train ----
X = df[["pkt_count", "byte_count", "avg_pkt_size"]]
y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# ---- Step 3: Train Random Forest Classifier ----
model = RandomForestClassifier(n_estimators=120, max_depth=12, random_state=42)
model.fit(X_train, y_train)

# ---- Step 4: Evaluate ----
y_pred = model.predict(X_test)
print("✅ Model training complete!")
print("Accuracy:", round(accuracy_score(y_test, y_pred) * 100, 2), "%")
print("\nClassification Report:\n", classification_report(y_test, y_pred))

# ---- Step 5: Save Model ----
joblib.dump(model, "model.pkl")
print("🎯 Model successfully saved as 'model.pkl'")
