import requests
import threading

# توكن البوت
TOKEN = "8807991739:AAE1ylkzxg8mi4yhVbcwSxxhzbEmvzfV0nc"

# رقم الشات
CHAT_ID = "5124123142"

# =========================================
# إرسال تنبيه Telegram
# =========================================

def send_telegram_alert(attack_type, source_ip):

    message = f"""

🚨 IDS ALERT 🚨

⚠️ Attack Detected!

🛑 Attack Type : {attack_type}

🌐 Source IP   : {source_ip}

🔒 IDS Security System

"""

    def send_request():
        try:
            url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
            requests.get(url, params={
                "chat_id": CHAT_ID,
                "text": message
            }, timeout=3)
            print("✅ Telegram Alert Sent")
        except Exception:
            pass

    threading.Thread(target=send_request, daemon=True).start()