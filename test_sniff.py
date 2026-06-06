from scapy.all import *

iface = r"\Device\NPF_{B9105955-11DF-4B54-84DB-7F9A3A7C8C8B}"

print("Listening for packets...")
sniff(iface=iface, prn=lambda x: print(x.summary()), count=10)