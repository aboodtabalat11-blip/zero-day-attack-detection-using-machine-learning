import requests

# =========================================
# التحقق إذا Local IP
# =========================================

def is_private_ip(ip):

    return (

        ip.startswith("192.168.") or
        ip.startswith("10.") or
        ip.startswith("172.") or
        ip.startswith("127.")

    )

# =========================================
# GeoIP Tracking
# =========================================

def get_ip_info(ip):

    # =========================================
    # إذا Local IP
    # =========================================

    if is_private_ip(ip):

        return {

            "country": "Local Network",
            "city": "Internal Device",
            "isp": "Private Network",
            "region": "LAN"

        }

    try:

        # API مجاني
        url = f"http://ip-api.com/json/{ip}"

        response = requests.get(url, timeout=5)

        data = response.json()

        # =========================================
        # استخراج البيانات
        # =========================================

        country = data.get("country", "Unknown")

        city = data.get("city", "Unknown")

        isp = data.get("isp", "Unknown")

        region = data.get("regionName", "Unknown")

        return {

            "country": country,
            "city": city,
            "isp": isp,
            "region": region

        }

    except:

        return {

            "country": "Unknown",
            "city": "Unknown",
            "isp": "Unknown",
            "region": "Unknown"

        }