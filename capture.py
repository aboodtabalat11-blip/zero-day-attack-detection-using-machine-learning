from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
from collections import defaultdict
from database import save_alert
from telegram_alert import send_telegram_alert
from ai_detector import detect_attack
from geoip import get_ip_info
from threat_intelligence import check_blacklist
import os

# =========================================
# تنظيف الشاشة
# =========================================

os.system("cls")

# =========================================
# ألوان
# =========================================

RED = "\033[91m"
GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
WHITE = "\033[97m"

RESET = "\033[0m"

# =========================================
# شعار
# =========================================

print(CYAN + """

========================================================
🛡️ IDS Saif - Enterprise AI IDS
🧠 Threat Intelligence Enabled
🌍 GeoIP Tracking Enabled
⚡ Real-Time Detection Enabled
========================================================

""" + RESET)

# =========================================
# العدادات
# =========================================

syn_counter = defaultdict(int)
icmp_counter = defaultdict(int)
udp_counter = defaultdict(int)
dos_counter = defaultdict(int)

bruteforce_counter = defaultdict(int)

port_scan_counter = defaultdict(set)

packet_counter = 0

# =========================================
# البروتوكولات
# =========================================

def protocol_name(proto):

    if proto == 6:
        return "TCP"

    elif proto == 17:
        return "UDP"

    elif proto == 1:
        return "ICMP"

    else:
        return "OTHER"

# =========================================
# مستوى التهديد
# =========================================

def threat_level(packet_size):

    if packet_size > 1800:

        return "CRITICAL"

    elif packet_size > 1400:

        return "HIGH"

    elif packet_size > 900:

        return "MEDIUM"

    else:

        return "LOW"

# =========================================
# إنشاء التنبيه
# =========================================

def create_alert(

    attack_type,
    src_ip,
    dst_ip,
    proto,
    packet_size,
    level

):

    print(f"\n🚨 ATTACK TYPE = {attack_type} [{level}]")
    
    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    save_alert(

        f"{attack_type} [{level}]",
        src_ip,
        dst_ip,
        proto,
        packet_size,
        current_time

    )

    send_telegram_alert(

        f"{attack_type} [{level}]",
        src_ip

    )

# =========================================
# تحليل الباكيت
# =========================================

def process_packet(packet):

    global packet_counter

    if IP in packet:
        print("PACKET RECEIVED")
      
        packet_counter += 1
     
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        proto = protocol_name(packet[IP].proto)

        packet_size = len(packet)

        level = threat_level(packet_size)

        # =========================================
        # AI Detection
        # =========================================

        ai_result = detect_attack(

            packet_size,
            proto

        )

        # =========================================
        # GeoIP
        # =========================================

        ip_info = get_ip_info(src_ip)

        country = ip_info["country"]

        city = ip_info["city"]

        isp = ip_info["isp"]

        # =========================================
        # Threat Intelligence
        # =========================================

        threat_info = check_blacklist(src_ip)

        blacklist_status = threat_info["status"]

        blacklist_threat = threat_info["threat"]

        description = threat_info["description"]

        # =========================================
        # عرض المعلومات
        # =========================================

        print(YELLOW + "=" * 75 + RESET)

        print(GREEN + f"[PACKET #{packet_counter}]" + RESET)

        print(CYAN + f"SRC IP         : {src_ip}" + RESET)

        print(CYAN + f"DST IP         : {dst_ip}" + RESET)

        print(WHITE + f"PROTOCOL       : {proto}" + RESET)

        print(WHITE + f"PACKET SIZE    : {packet_size}" + RESET)

        print(WHITE + f"THREAT LEVEL   : {level}" + RESET)

        print(WHITE + f"AI RESULT      : {ai_result}" + RESET)

        print(WHITE + f"COUNTRY        : {country}" + RESET)

        print(WHITE + f"CITY           : {city}" + RESET)

        print(WHITE + f"ISP            : {isp}" + RESET)

        print(WHITE + f"BLACKLIST      : {blacklist_status}" + RESET)

        print(WHITE + f"INTEL LEVEL    : {blacklist_threat}" + RESET)

        print(WHITE + f"DESCRIPTION    : {description}" + RESET)

        # =========================================
        # Blacklisted IP
        # =========================================

        if blacklist_status == "BLACKLISTED":

            print(RED + "\n🚨 BLACKLISTED IP DETECTED 🚨\n" + RESET)

            create_alert(

                "Blacklisted IP",
                src_ip,
                dst_ip,
                proto,
                packet_size,
                "CRITICAL"

            )

        # =========================================
        # AI Attack Detection
        # =========================================

        if ai_result["result"] == "ATTACK":

            print(RED + "\n🚨 AI ATTACK DETECTED 🚨\n" + RESET)

            print(
                RED +
                f"AI Confidence : {ai_result['confidence']}%" +
                RESET
            )

            create_alert(

                "AI Attack",
                src_ip,
                dst_ip,
                proto,
                packet_size,
                level

            )

        # =========================================
        # SYN Flood — threshold: 50
        # =========================================

        if TCP in packet:

            if packet[TCP].flags == "S":

                syn_counter[src_ip] += 1

                if syn_counter[src_ip] > 50:

                    print(RED + "\n🚨 SYN FLOOD DETECTED 🚨\n" + RESET)

                    create_alert(

                        "SYN Flood",
                        src_ip,
                        dst_ip,
                        proto,
                        packet_size,
                        "CRITICAL"

                    )

                    syn_counter[src_ip] = 0

        # =========================================
        # Brute Force Detection — threshold: 20
        # =========================================

        if TCP in packet:

            target_port = packet[TCP].dport

            if target_port in [21, 22, 3389]:

                bruteforce_counter[src_ip] += 1

                if bruteforce_counter[src_ip] > 20:

                    print(
                        RED +
                        "\n🚨 BRUTE FORCE DETECTED 🚨\n" +
                        RESET
                    )

                    create_alert(

                        "Brute Force",
                        src_ip,
                        dst_ip,
                        proto,
                        packet_size,
                        "CRITICAL"

                    )

                    bruteforce_counter[src_ip] = 0

        # =========================================
        # Port Scan — threshold: 15
        # =========================================

        if TCP in packet:

            port_scan_counter[src_ip].add(

                packet[TCP].dport

            )

            if len(port_scan_counter[src_ip]) > 15:

                print(RED + "\n🚨 PORT SCAN DETECTED 🚨\n" + RESET)

                create_alert(

                    "Port Scan",
                    src_ip,
                    dst_ip,
                    proto,
                    packet_size,
                    "HIGH"

                )

                port_scan_counter[src_ip].clear()

        # =========================================
        # ICMP Flood — threshold: 50
        # =========================================

        if ICMP in packet:

            icmp_counter[src_ip] += 1

            if icmp_counter[src_ip] > 50:

                print(RED + "\n🚨 ICMP FLOOD DETECTED 🚨\n" + RESET)

                create_alert(

                    "ICMP Flood",
                    src_ip,
                    dst_ip,
                    proto,
                    packet_size,
                    "HIGH"

                )

                icmp_counter[src_ip] = 0

        # =========================================
        # UDP Flood — threshold: 150
        # =========================================

        if proto == "UDP":

            udp_counter[src_ip] += 1

            if udp_counter[src_ip] > 150:

                print(RED + "\n🚨 UDP FLOOD DETECTED 🚨\n" + RESET)

                create_alert(

                    "UDP Flood",
                    src_ip,
                    dst_ip,
                    proto,
                    packet_size,
                    "CRITICAL"

                )

                udp_counter[src_ip] = 0

        # =========================================
        # DoS Detection — threshold: 200
        # =========================================

        dos_counter[src_ip] += 1

        if dos_counter[src_ip] > 200:

            print(
                RED +
                "\n🚨 DOS ATTACK DETECTED 🚨\n" +
                RESET
            )

            create_alert(

                "DoS Attack",
                src_ip,
                dst_ip,
                proto,
                packet_size,
                "CRITICAL"

            )

            dos_counter[src_ip] = 0


# =========================================
# بدء المراقبة
# =========================================

print(GREEN + "\n[+] Enterprise AI Monitoring Started...\n" + RESET)

send_telegram_alert(
    "TEST ALERT",
    "127.0.0.1"
)

try:

   sniff(
    iface=r"\Device\NPF_{B9105955-11DF-4B54-84DB-7F9A3A7C8C8B}",
    prn=process_packet,
    store=False,
    filter="ip"
)

except KeyboardInterrupt:

    print("\n\n[!] IDS Saif Stopped Successfully")