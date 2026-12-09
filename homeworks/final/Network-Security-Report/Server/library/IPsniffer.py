from scapy.all import sniff, IP, IPv6
import json
import os

# Build file path
DIRECTORY = "ip-data"
os.makedirs(DIRECTORY, exist_ok = True)
FILE_PATH = os.path.join(DIRECTORY , "ip-list.json")


# Empty List of packets
DATA = []


def IP_monitor(packet):
    if packet.haslayer(IP):
        ip = packet[IP].dst
        name = "IP"
    elif packet.haslayer(IPv6):
        ip = packet[IPv6].dst
        name = "IPv6"

    # Append a list of IP addresses extracted from packets
    ip = {name: ip}
    DATA.append(ip)
    json_dump(DATA)


def json_dump(data):
    # JSON dump list of IP addresses
    with open(FILE_PATH, 'w+') as file:
        json.dump(data, file,indent=1)


def sniffer(count):
    if count < 100:
        return "Please provide a larger sample count greater than 100."
    else:
        sniff(prn = IP_monitor, count = count)
