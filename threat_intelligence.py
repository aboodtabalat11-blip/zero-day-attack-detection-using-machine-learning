# =========================================
# Threat Intelligence Database
# =========================================

# IPs تجريبية خطيرة
BLACKLISTED_IPS = [

    "185.220.101.1",
    "45.95.147.10",
    "103.145.13.90",
    "91.219.236.222",
    "192.168.1.50"

]

# =========================================
# فحص الـ IP
# =========================================

def check_blacklist(ip):

    if ip in BLACKLISTED_IPS:

        return {

            "status": "BLACKLISTED",
            "threat": "HIGH",
            "description": "Known Malicious IP"

        }

    else:

        return {

            "status": "CLEAN",
            "threat": "LOW",
            "description": "No Threat Found"

        }