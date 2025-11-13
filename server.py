import socket
import threading
import struct
import time
import ipaddress
import json
import subprocess
import logging

# Logging setup
logging.basicConfig(filename='ddos_guard_server.log', level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

# Server settings
HOST = '0.0.0.0'  # bind all interfaces
PORT = 9999

# Network interface to capture (Linux)
INTERFACE = 'ens160'  # change to your VPS interface
AUTO_BLOCK = False
IPSET_MODE = False
SIGNATURES = ["GET /", "USER ", "NTP"]

ip_stats = {}  # store live stats

# -----------------------
# Packet capture
# -----------------------
def capture_packets():
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((INTERFACE, 0))
    except Exception as e:
        logging.error(f"Failed to create raw socket: {e}")
        return

    logging.info(f"Started packet capture on {INTERFACE}")

    while True:
        try:
            packet, addr = sock.recvfrom(65536)
            process_packet(packet)
        except Exception as e:
            logging.error(f"Packet capture error: {e}")

# -----------------------
# Packet processing
# -----------------------
def process_packet(packet):
    if len(packet) < 34:  # minimum Ethernet+IP header
        return

    eth_proto = struct.unpack('!H', packet[12:14])[0]
    if eth_proto != 0x0800:  # IPv4 only
        return

    ip_header = packet[14:34]
    ip_src = struct.unpack('!I', ip_header[12:16])[0]
    proto = ip_header[9]

    ip_addr = str(ipaddress.IPv4Address(ip_src))
    stats = ip_stats.get(ip_addr, {'packets':0,'bytes':0,'syns':0,'udp':0,'icmp':0})
    stats['packets'] += 1
    stats['bytes'] += len(packet)
    if proto == 6:
        stats['syns'] += 1
    elif proto == 17:
        stats['udp'] += 1
    elif proto == 1:
        stats['icmp'] += 1
    ip_stats[ip_addr] = stats

    payload = packet[34:]
    check_signatures(payload, ip_addr)

# -----------------------
# Signature checking
# -----------------------
def check_signatures(payload, ip):
    try:
        payload_str = payload.decode(errors='ignore')
        for sig in SIGNATURES:
            if sig in payload_str:
                logging.info(f"Signature match: {sig} from {ip}")
                if AUTO_BLOCK:
                    block_ip(ip)
    except Exception as e:
        logging.error(f"Signature check error: {e}")

# -----------------------
# IP blocking
# -----------------------
def block_ip(ip):
    cmd = f"ipset add adv_ddos_set {ip} -exist" if IPSET_MODE else f"iptables -I INPUT -s {ip} -j DROP"
    try:
        result = subprocess.run(cmd, shell=True, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        logging.info(f"Blocked IP {ip}, Output: {result.stdout.decode()}")
    except subprocess.CalledProcessError as e:
        logging.error(f"Failed to block IP {ip}: {e.stderr.decode()}")

# -----------------------
# Client handler
# -----------------------
def handle_client(conn, addr):
    logging.info(f"Client connected: {addr}")
    try:
        while True:
            # Copy stats to avoid modification during iteration
            with threading.Lock():
                stats_copy = dict(ip_stats)

            data = json.dumps(stats_copy).encode()
            length = len(data)
            # send 4-byte length header
            conn.sendall(length.to_bytes(4, 'big'))
            conn.sendall(data)
            time.sleep(1)
    except Exception as e:
        logging.info(f"Client {addr} disconnected: {e}")
    finally:
        conn.close()

# -----------------------
# Main server
# -----------------------
def main():
    threading.Thread(target=capture_packets, daemon=True).start()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        logging.info(f"Server listening on {HOST}:{PORT}")
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    main()

