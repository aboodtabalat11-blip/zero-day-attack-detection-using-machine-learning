import requests

TOKEN = "8807991739:AAE1ylkzxg8mi4yhVbcwSxxhzbEmvzfV0nc"

CHAT_ID = "5124123142"

message = "🚨 IDS SAIF ALERT TEST 🚨"

url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"

response = requests.get(url, params={

    "chat_id": CHAT_ID,
    "text": message

})

print(response.text)