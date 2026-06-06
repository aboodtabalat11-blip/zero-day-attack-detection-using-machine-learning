import sqlite3

# =========================================
# إنشاء قاعدة البيانات
# =========================================

conn = sqlite3.connect("ids.db")

cursor = conn.cursor()

cursor.execute("""

CREATE TABLE IF NOT EXISTS alerts(

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    attack_type TEXT,

    source_ip TEXT,

    destination_ip TEXT,

    protocol TEXT,

    packet_size INTEGER,

    time TEXT

)

""")

conn.commit()
conn.close()

# =========================================
# حفظ التنبيه
# =========================================

def save_alert(

    attack_type,
    source_ip,
    destination_ip,
    protocol,
    packet_size,
    time

):

    conn = sqlite3.connect("ids.db")

    cursor = conn.cursor()

    cursor.execute("""

    INSERT INTO alerts(

        attack_type,
        source_ip,
        destination_ip,
        protocol,
        packet_size,
        time

    )

    VALUES (?, ?, ?, ?, ?, ?)

    """, (

        attack_type,
        source_ip,
        destination_ip,
        protocol,
        packet_size,
        time

    ))

    conn.commit()

    conn.close()

    print("✅ Alert Saved To Database")