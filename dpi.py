# DPI Engine - Deep Packet Inspection
# Made by Harsh Singh

from scapy.all import rdpcap, IP, TCP, UDP, Raw
from collections import defaultdict
import re

# ─── Configuration ───────────────────────────────────────
BLOCKED_DOMAINS = ["youtube", "facebook", "tiktok"]
BLOCKED_IPS = ["192.168.1.101"]  # Facebook ka IP block  # Add IPs to block e.g. ["192.168.1.50"]

# ─── App Detection ───────────────────────────────────────
def detect_app(domain):
    domain = domain.lower()
    if "youtube" in domain:   return "YouTube"
    if "facebook" in domain:  return "Facebook"
    if "google" in domain:    return "Google"
    if "github" in domain:    return "GitHub"
    if "tiktok" in domain:    return "TikTok"
    if "instagram" in domain: return "Instagram"
    return "Unknown"

# ─── SNI Extractor (HTTPS) ───────────────────────────────
def extract_sni(payload):
    try:
        data = bytes(payload)
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        offset = 43
        session_len = data[offset]
        offset += 1 + session_len
        cipher_len = int.from_bytes(data[offset:offset+2], 'big')
        offset += 2 + cipher_len
        comp_len = data[offset]
        offset += 1 + comp_len
        ext_len = int.from_bytes(data[offset:offset+2], 'big')
        offset += 2
        end = offset + ext_len
        while offset + 4 <= end:
            ext_type = int.from_bytes(data[offset:offset+2], 'big')
            ext_data_len = int.from_bytes(data[offset+2:offset+4], 'big')
            offset += 4
            if ext_type == 0x0000:
                sni_len = int.from_bytes(data[offset+3:offset+5], 'big')
                sni = data[offset+5:offset+5+sni_len].decode('utf-8', errors='ignore')
                return sni if sni else None
            offset += ext_data_len
    except:
        pass
    return None

# ─── HTTP Host Extractor ─────────────────────────────────
def extract_http_host(payload):
    try:
        text = bytes(payload).decode('utf-8', errors='ignore')
        match = re.search(r'Host:\s*([^\r\n]+)', text)
        if match:
            return match.group(1).strip()
    except:
        pass
    return None

# ─── Main DPI Engine ─────────────────────────────────────
def run_dpi(pcap_file):
    print("=" * 60)
    print("     DPI ENGINE - Deep Packet Inspection")
    print("     Made by Harsh Singh | ECE 2026")
    print("=" * 60)

    packets = rdpcap(pcap_file)
    
    total = 0
    forwarded = 0
    dropped = 0
    app_stats = defaultdict(int)
    detected_domains = []

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        
        total += 1
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        domain = None
        
        # Check blocked IPs
        if src_ip in BLOCKED_IPS:
            dropped += 1
            continue

        # Extract domain from HTTPS (SNI)
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            if pkt[TCP].dport == 443:
                domain = extract_sni(pkt[Raw].load)
            
            # Extract domain from HTTP
            elif pkt[TCP].dport == 80:
                domain = extract_http_host(pkt[Raw].load)

        # Classify and block
        if domain:
            app = detect_app(domain)
            app_stats[app] += 1
            if domain not in detected_domains:
                detected_domains.append(domain)
            
            # Check if blocked
            blocked = any(b in domain.lower() for b in BLOCKED_DOMAINS)
            if blocked:
                dropped += 1
                print(f"  🚫 BLOCKED: {domain} ({app})")
                continue
        
        forwarded += 1

    # ─── Report ──────────────────────────────────────────
    print("\n" + "=" * 60)
    print("                  REPORT")
    print("=" * 60)
    print(f"  Total Packets  : {total}")
    print(f"  Forwarded      : {forwarded}")
    print(f"  Dropped        : {dropped}")
    print("\n  Application Breakdown:")
    for app, count in sorted(app_stats.items(), key=lambda x: -x[1]):
        print(f"    {app:<20} {count} packets")
    print("\n  Detected Domains:")
    for d in detected_domains:
        print(f"    - {d} → {detect_app(d)}")
    print("=" * 60)

# ─── Run ─────────────────────────────────────────────────
if __name__ == "__main__":
    run_dpi("test.pcap")