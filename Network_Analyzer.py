from scapy.all import sniff, IP, TCP

ADAPTER_NAME = "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter"

def log_alert(message):
    """Prints to the screen and immediately writes to a text file."""
    print(message)
    with open("network_alerts.txt", "a") as f:
        f.write(message + "\n")

def analyze_packet(packet):
    """Analyzes the packet for unencrypted traffic."""
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        dst_port = packet[TCP].dport

        
        if dst_port == 80:
            log_alert(f"[ALERT] Unencrypted HTTP traffic! Source: {ip_src} -> Destination: {ip_dst}:80")
            
        
        elif dst_port == 21:
            log_alert(f"[ALERT] Unencrypted FTP traffic! Source: {ip_src} -> Destination: {ip_dst}:21")

def main():
    print(f"Starting Network Sniffer on: {ADAPTER_NAME}")
    print("Monitoring for unencrypted HTTP (80) and FTP (21).")
    print("Alerts will be saved instantly to 'network_alerts.txt' in your current folder.")
    print("Press Ctrl+C to stop (or just close the terminal window if it freezes).")
    
    try:
        sniff(iface=ADAPTER_NAME, filter="tcp", prn=analyze_packet, store=False)
        
    except KeyboardInterrupt:
        print("\nSniffer stopped cleanly. Check 'network_alerts.txt' for your logs.")
    except Exception as e:
        print(f"\n[CRASH] The application stopped due to an error: {e}")

if __name__ == "__main__":
    main()