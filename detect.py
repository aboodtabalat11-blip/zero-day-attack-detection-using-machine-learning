import joblib
import pandas as pd

# تحميل النموذج
model = joblib.load("model/ids_model.pkl")

# بيانات جديدة
sample = pd.DataFrame({
    "packets":[650],
    "duration":[14]
})

# توقع
prediction = model.predict(sample)

print("Prediction:", prediction[0])