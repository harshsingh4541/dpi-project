from scapy.all import *

def make_sni_packet(src, dst, domain):
    domain_bytes = domain.encode()
    sni_len = len(domain_bytes)
    sni_data = (
        b"\x00" + (sni_len + 3).to_bytes(2, 'big') +
        b"\x00" + sni_len.to_bytes(2, 'big') +
        domain_bytes
    )
    ext_len = len(sni_data)
    hello = (
        b"\x16\x03\x01\x00\x00"  # TLS record
        b"\x01\x00\x00\x00"       # Client Hello
        b"\x03\x03"               # Version
        + b"\x00" * 32            # Random
        + b"\x00"                 # Session ID len
        + b"\x00\x02\xff\x01"    # Cipher suites
        + b"\x01\x00"            # Compression
        + ext_len.to_bytes(2, 'big')
        + sni_data
    )
    return (Ether()/IP(src=src, dst=dst)/TCP(sport=12345, dport=443)/Raw(load=hello))

packets = []

# Google HTTP
packets.append(
    Ether()/IP(src="192.168.1.100", dst="142.250.185.206")/
    TCP(sport=11111, dport=80)/
    Raw(load=b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n")
)

# YouTube HTTPS (will be BLOCKED)
packets.append(make_sni_packet("192.168.1.100", "142.250.185.207", "www.youtube.com"))

# Facebook HTTPS (will be BLOCKED)
packets.append(make_sni_packet("192.168.1.101", "157.240.241.35", "www.facebook.com"))

# GitHub HTTPS (will be FORWARDED)
packets.append(make_sni_packet("192.168.1.102", "140.82.112.4", "github.com"))

wrpcap("test.pcap", packets)
print("✅ test.pcap created with SNI packets!")