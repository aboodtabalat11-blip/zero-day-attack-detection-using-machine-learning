import joblib
import pandas as pd

# =========================================
# تحميل الموديل
# =========================================

model = joblib.load(

    "ai_model.pkl"

)

# =========================================
# كشف الهجوم
# =========================================

def detect_attack(

    packet_size,
    protocol

):

    proto_num = 0

    if protocol == "TCP":

        proto_num = 6

    elif protocol == "UDP":

        proto_num = 17

    elif protocol == "ICMP":

        proto_num = 1

    # =========================================
    # DataFrame صحيح
    # =========================================

    features = pd.DataFrame([{

        "packet_size": packet_size,
        "protocol": proto_num

    }])

       # =========================================
    # Prediction
    # =========================================

    prediction = model.predict(

        features

    )

    probability = model.predict_proba(

        features

    )

    confidence = float(
        round(
            max(probability[0]) * 100,
            2
        )
    )

    # =========================================
    # النتيجة
    # =========================================

    if prediction[0] == 1:

        return {

            "result": "ATTACK",
            "confidence": confidence

        }

    else:

        return {

            "result": "NORMAL",
            "confidence": confidence

        }