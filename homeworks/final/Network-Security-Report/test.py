import argparse
from scapy.all import sniff, Ether, IP, TCP, ARP
from scapy.utils import wrpcap
from colorama import Fore, Style, init
from datetime import datetime
import os
import sys

# Initialize colorama
init(autoreset=True)

# List to store captured packets
captured_packets = []

# Function to process and display packets
def packet_callback(packet):
    captured_packets.append(packet)

    print(f"\n{Fore.CYAN}{'-'*50}")
    print(f"{Fore.GREEN}{Style.BRIGHT}📦 Packet Captured:")
    print(f"{Fore.CYAN}{'-'*50}{Style.RESET_ALL}")

    if packet.haslayer(Ether):
        print(f"{Fore.YELLOW}🔸 Ethernet Frame:")
        print(f"   {Fore.WHITE}Source MAC      : {packet[Ether].src}")
        print(f"   Destination MAC : {packet[Ether].dst}")
        print(f"{Fore.CYAN}{'-'*50}{Style.RESET_ALL}")

    if packet.haslayer(IP):
        print(f"{Fore.YELLOW}🌐 IP Packet:")
        print(f"   {Fore.WHITE}Source IP       : {packet[IP].src}")
        print(f"   Destination IP  : {packet[IP].dst}")
        print(f"{Fore.CYAN}{'-'*50}{Style.RESET_ALL}")

    if packet.haslayer(TCP):
        print(f"{Fore.YELLOW}🔌 TCP Segment:")
        print(f"   {Fore.WHITE}Source Port     : {packet[TCP].sport}")
        print(f"   Destination Port: {packet[TCP].dport}")
        print(f"{Fore.CYAN}{'-'*50}{Style.RESET_ALL}")

    if packet.haslayer(ARP):
        print(f"{Fore.YELLOW}📡 ARP Packet:")
        print(f"   {Fore.WHITE}Sender MAC      : {packet[ARP].hwsrc}")
        print(f"   Target MAC     : {packet[ARP].hwdst}")
        print(f"   Operation      : {packet[ARP].op}")
        print(f"{Fore.CYAN}{'-'*50}{Style.RESET_ALL}")

# Function to start sniffing
def start_sniffing(interface=None, count=0, bpf_filter=None):
    print(f"{Fore.GREEN}{Style.BRIGHT}🚀 Starting Packet Sniffer... Press Ctrl+C to stop.\n")
    try:
        sniff(iface=interface, prn=packet_callback, store=False, count=count, filter=bpf_filter)
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}⚡ Stopping capture...")
    except PermissionError:
        print(f"{Fore.RED}🚫 Permission denied! Try running as Administrator or root.")
        sys.exit(1)
    except Exception as e:
        print(f"{Fore.RED}🚫 Error occurred: {e}")
        sys.exit(1)
    finally:
        if captured_packets:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            pcap_file = f"captured_{timestamp}.pcap"
            wrpcap(pcap_file, captured_packets)
            print(f"\n{Fore.MAGENTA}{Style.BRIGHT}📁 Packets saved to {pcap_file}")
        print(f"{Fore.GREEN}✅ Sniffing session ended.\n")

# Main
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple Packet Sniffer Tool")
    parser.add_argument("-i", "--interface", type=str, help="Interface to sniff on (e.g., eth0, wlan0)")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 for infinite)")
    parser.add_argument("-f", "--filter", type=str, help="BPF filter (e.g., 'tcp', 'udp', 'arp')")

    args = parser.parse_args()

    start_sniffing(interface=args.interface, count=args.count, bpf_filter=args.filter)
