from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, send_file
from flask_socketio import SocketIO
from threading import Thread
import sqlite3
import database
import os
import time

app = Flask(__name__)
app.secret_key = "ids_final_key"

socketio = SocketIO(app, cors_allowed_origins="*")

USERS = {
    "admin": {"password": "1234", "role": "admin"},
    "analyst": {"password": "1234", "role": "analyst"},
    "viewer": {"password": "1234", "role": "viewer"}
}
@app.route("/", methods=["GET", "POST"])
def login():

    error = ""

    if request.method == "POST":

        u = request.form["username"]
        p = request.form["password"]

        if u in USERS and USERS[u]["password"] == p:

            session["user"] = u
            session["role"] = USERS[u]["role"]

            return redirect(url_for("dashboard"))

        error = "Login Failed"

    return render_template(
        "login.html",
        error=error
    )

@app.route("/dashboard")

def dashboard():

    
    if "user" not in session:
        return redirect(url_for("login"))

    search = request.args.get("search", "")
    protocol_filter = request.args.get("protocol", "")

    conn = sqlite3.connect("ids.db")
    c = conn.cursor()

    from datetime import datetime

    today = datetime.now().strftime("%Y-%m-%d")

    c.execute("""
    SELECT COUNT(*)
    FROM alerts
    WHERE time LIKE ?
    """, (today + "%",))

    today_alerts = c.fetchone()[0] 

    query = "SELECT * FROM alerts WHERE 1=1"
    params = []

    if search:
        query += " AND (source_ip LIKE ? OR attack_type LIKE ?)"
        params.extend([
            f"%{search}%",
            f"%{search}%"
        ])

    if protocol_filter:
        query += " AND protocol=?"
        params.append(protocol_filter)

    query += " ORDER BY id DESC"

    c.execute(query, params)
    alerts = c.fetchall()
    print("FIRST ALERT =", alerts[0] if alerts else "NO DATA")
    c.execute("SELECT COUNT(*) FROM alerts")
    total = c.fetchone()[0]

    c.execute("SELECT COUNT(DISTINCT source_ip) FROM alerts")
    ips = c.fetchone()[0]

    c.execute("SELECT MAX(packet_size) FROM alerts")
    maxp = c.fetchone()[0] or 0

    c.execute("SELECT COUNT(*) FROM alerts WHERE protocol='TCP'")
    tcp = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE protocol='UDP'")
    udp = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE protocol='ICMP'")
    icmp = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%CRITICAL%'")
    critical = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%HIGH%'")
    high = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%MEDIUM%'")
    medium = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%LOW%'")
    low = c.fetchone()[0]


    c.execute("""
    SELECT source_ip, COUNT(*)
    FROM alerts
    GROUP BY source_ip
    ORDER BY COUNT(*) DESC
    LIMIT 1
    """)

    top_ip = c.fetchone()
    c.execute("""
    SELECT attack_type, COUNT(*)
    FROM alerts
    GROUP BY attack_type
    ORDER BY COUNT(*) DESC
    LIMIT 1
    """)

    top_attack = c.fetchone()
    
    if top_attack:
        common_attack = top_attack[0]
    else:
        common_attack = "N/A"

    conn.close()


    if top_ip:
        dangerous_ip = top_ip[0]
    else:
        dangerous_ip = "N/A"
    print("TODAY ALERTS =", today_alerts)
    return render_template(
    "dashboard.html",
    alerts=alerts,

    total=total,
    ips=ips,
    maxp=maxp,

    tcp=tcp,
    udp=udp,
    icmp=icmp,

    critical=critical,
    high=high,
    medium=medium,
    low=low,

    dangerous_ip=dangerous_ip,
    today_alerts=today_alerts,
    search=search,
    protocol_filter=protocol_filter,

    common_attack=common_attack,

    user=session["user"],
    role=session["role"]
)

    

@app.route("/delete/<int:id>")
def delete(id):

    if session.get("role") != "admin":
        return "NO ACCESS"

    conn = sqlite3.connect("ids.db")
    c = conn.cursor()

    c.execute("DELETE FROM alerts WHERE id=?", (id,))
    conn.commit()
    conn.close()

    return redirect(url_for("dashboard"))

def emit_update():

    conn = sqlite3.connect("ids.db")
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM alerts")
    total = c.fetchone()[0]

    c.execute("SELECT COUNT(DISTINCT source_ip) FROM alerts")
    ips = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE protocol='TCP'")
    tcp = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE protocol='UDP'")
    udp = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE protocol='ICMP'")
    icmp = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%CRITICAL%'")
    critical = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%HIGH%'")
    high = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%MEDIUM%'")
    medium = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%LOW%'")
    low = c.fetchone()[0] 

    conn.close()

    socketio.emit("stats", {
    "total": total,
    "ips": ips,
    "tcp": tcp,
    "udp": udp,
    "icmp": icmp,

    "critical": critical,
    "high": high,
    "medium": medium,
    "low": low
})

    print("Socket Update Sent")

def live_updates():

    while True:

        emit_update()

        time.sleep(2)

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))

@app.route("/report")
def report():

    conn = sqlite3.connect("ids.db")
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM alerts")
    total = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%CRITICAL%'")
    critical = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%HIGH%'")
    high = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%MEDIUM%'")
    medium = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE attack_type LIKE '%LOW%'")
    low = c.fetchone()[0]

    c.execute("""
    SELECT attack_type, source_ip, protocol, packet_size, time
    FROM alerts
    ORDER BY id DESC
    LIMIT 10
    """)

    latest = c.fetchall()

    c.execute("""
    SELECT source_ip, COUNT(*)
    FROM alerts
    GROUP BY source_ip
    ORDER BY COUNT(*) DESC
    LIMIT 5
    """)

    top_ips = c.fetchall()

    conn.close()

    pdf = SimpleDocTemplate("IDS_Report.pdf")

    styles = getSampleStyleSheet()

    # =========================================
    # ستايلات التقرير المخصصة
    # =========================================
    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.whitesmoke,
        alignment=1, # توسيط
        spaceAfter=20
    )

    heading_style = ParagraphStyle(
        'HeadingStyle',
        parent=styles['Heading2'],
        fontSize=16,
        textColor=colors.lightblue,
        spaceAfter=10,
        spaceBefore=15
    )

    normal_style = ParagraphStyle(
        'NormalStyle',
        parent=styles['Normal'],
        textColor=colors.whitesmoke
    )

    content = []

    # العنوان الرئيسي وتاريخ التقرير
    content.append(Paragraph("Enterprise Security AI - IDS Report", title_style))
    content.append(Paragraph(f"<b>Generated on:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal_style))
    content.append(Spacer(1, 20))

    # جدول الإحصائيات (Summary Table)
    summary_data = [
        ["Metric", "Value"],
        ["Total Alerts", str(total)],
        ["Critical Attacks", str(critical)],
        ["High Attacks", str(high)],
        ["Medium Attacks", str(medium)],
        ["Low Attacks", str(low)]
    ]
    
    summary_table = Table(summary_data, colWidths=[200, 100])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#2a2a35')),
        ('TEXTCOLOR', (0, 1), (-1, -1), colors.whitesmoke),
        ('GRID', (0, 0), (-1, -1), 1, colors.lightgrey),
    ]))
    
    content.append(Paragraph("Executive Summary", heading_style))
    content.append(summary_table)
    content.append(Spacer(1, 20))

    # جدول أبرز المهاجمين (Top IPs)
    content.append(Paragraph("Top Attacker IPs", heading_style))
    if top_ips:
        top_ips_data = [["Source IP", "Attack Count"]]
        for ip in top_ips:
            top_ips_data.append([ip[0], str(ip[1])])
        
        top_ips_table = Table(top_ips_data, colWidths=[200, 100])
        top_ips_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkred),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#3a2525')),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.whitesmoke),
            ('GRID', (0, 0), (-1, -1), 1, colors.lightgrey),
        ]))
        content.append(top_ips_table)
    else:
        content.append(Paragraph("No attackers found.", normal_style))

    content.append(Spacer(1, 20))

    # جدول أحدث الهجمات (Latest Attacks)
    content.append(Paragraph("Latest 10 Attacks", heading_style))
    if latest:
        latest_data = [["Attack Type", "Source IP", "Protocol", "Size (bytes)", "Time"]]
        for row in latest:
            latest_data.append([row[0], row[1], row[2], str(row[3]), row[4]])
        
        latest_table = Table(latest_data, colWidths=[120, 100, 60, 70, 120])
        latest_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.dimgrey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#2d2d2d')),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.whitesmoke),
            ('GRID', (0, 0), (-1, -1), 1, colors.lightgrey),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
        ]))
        content.append(latest_table)
    else:
        content.append(Paragraph("No recent attacks found.", normal_style))

    # =========================================
    # تلوين خلفية الـ PDF
    # =========================================
    def draw_background(canvas, doc):
        canvas.saveState()
        # لون خلفية داكن (Dark Mode)
        canvas.setFillColor(colors.HexColor("#1e1e2f")) 
        canvas.rect(0, 0, doc.pagesize[0], doc.pagesize[1], fill=1, stroke=0)
        canvas.restoreState()

    pdf.build(content, onFirstPage=draw_background, onLaterPages=draw_background)

    return send_file(
        "IDS_Report.pdf",
        as_attachment=True
    )

if __name__ == "__main__":

    thread = Thread(
        target=live_updates,
        daemon=True
    )

    thread.start()

    import webbrowser
    webbrowser.open("http://127.0.0.1:5000")

    socketio.run(
        app,
        host="127.0.0.1",
        port=5000,
        debug=False
    )
