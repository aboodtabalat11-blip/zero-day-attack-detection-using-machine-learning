
import pandas as pd
import random

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score

import joblib

# =========================================
# إنشاء Dataset أكبر
# =========================================

dataset = []

# NORMAL TRAFFIC

for _ in range(1000):

    dataset.append({

        "packet_size": random.randint(40, 1200),

        "protocol": random.choice([1, 6, 17]),

        "label": 0

    })

# ATTACK TRAFFIC

for _ in range(1000):

    dataset.append({

        "packet_size": random.randint(1500, 65000),

        "protocol": random.choice([1, 6, 17]),

        "label": 1

    })

# =========================================
# DataFrame
# =========================================

df = pd.DataFrame(dataset)

# =========================================
# Features
# =========================================

X = df[

    [
        "packet_size",
        "protocol"
    ]

]

y = df["label"]

# =========================================
# Split
# =========================================

X_train, X_test, y_train, y_test = train_test_split(

    X,
    y,

    test_size=0.2,

    random_state=42

)

# =========================================
# Model
# =========================================

model = RandomForestClassifier(

    n_estimators=200,

    random_state=42

)

# =========================================
# Train
# =========================================

model.fit(

    X_train,
    y_train

)

# =========================================
# Test
# =========================================

pred = model.predict(

    X_test

)

acc = accuracy_score(

    y_test,
    pred

)

print(

    f"\nAccuracy : {acc*100:.2f}%"

)

# =========================================
# Save
# =========================================

joblib.dump(

    model,

    "ai_model.pkl"

)

print(

    "\n✅ New AI Model Saved"

)