import folium

# =========================================
# إنشاء خريطة
# =========================================

attack_map = folium.Map(

    location=[20,0],
    zoom_start=2

)

# =========================================
# هجمات تجريبية
# =========================================

attacks = [

    {

        "ip":"192.168.1.5",
        "country":"USA",
        "lat":37.0902,
        "lon":-95.7129

    },

    {

        "ip":"10.0.0.7",
        "country":"Germany",
        "lat":51.1657,
        "lon":10.4515

    },

    {

        "ip":"172.16.0.1",
        "country":"Russia",
        "lat":61.5240,
        "lon":105.3188

    }

]

# =========================================
# إضافة Markers
# =========================================

for attack in attacks:

    folium.Marker(

        [attack["lat"], attack["lon"]],

        popup=f"""
        ATTACK DETECTED

        IP: {attack['ip']}
        COUNTRY: {attack['country']}
        """,

        icon=folium.Icon(

            color="red",
            icon="warning-sign"

        )

    ).add_to(attack_map)

# =========================================
# حفظ الخريطة
# =========================================

attack_map.save(

    "templates/attack_map.html"

)

print("\n✅ Attack Map Generated")