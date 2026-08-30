#!/usr/bin/python3
from bcc import BPF
import socket
import struct
import csv
import os
from datetime import datetime

# 1. Program C eBPF (Tracepoint)
bpf_text = """
struct ipv4_data_t {
    u32 saddr;
    u32 daddr;
    u16 dport;
    u16 sport;
    int state;
};

BPF_PERF_OUTPUT(ipv4_events);

TRACEPOINT_PROBE(sock, inet_sock_set_state) {
    if (args->family != 2) return 0;
    if (args->newstate != 2 && args->newstate != 1) return 0;

    struct ipv4_data_t data = {};
    __builtin_memcpy(&data.saddr, args->saddr, 4);
    __builtin_memcpy(&data.daddr, args->daddr, 4);
    
    data.dport = args->dport;
    data.sport = args->sport;
    data.state = args->newstate;
    
    ipv4_events.perf_submit(args, &data, sizeof(data));
    return 0;
}
"""

# 2. Persiapan Berkas CSV
CSV_FILE = "dataset.csv"
# Tentukan status trafik saat ini (Berguna saat kita menembakkan serangan nanti)
CURRENT_LABEL = "NORMAL"

# Buat header CSV jika file belum ada
if not os.path.isfile(CSV_FILE):
    with open(CSV_FILE, mode='w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(["Timestamp", "Src_IP", "Src_Port", "Dst_IP", "Dst_Port", "TCP_State", "Label"])

# 3. Inisialisasi BPF
print(f"Membangun modul eBPF... Mode Perekaman: {CURRENT_LABEL}")
b = BPF(text=bpf_text)
print("Tersambung ke Kernel! Memfilter noise dan merekam trafik East-West ke dataset.csv...")
print("-" * 80)

# 4. Fungsi Callback & Logika Filter
def print_ipv4_event(cpu, data, size):
    event = b["ipv4_events"].event(data)
    
    src_ip = socket.inet_ntoa(struct.pack("<I", event.saddr))
    dst_ip = socket.inet_ntoa(struct.pack("<I", event.daddr))
    
    # FILTER LOGIC: Buang trafik noise (127.0.0.1 dan komunikasi internal node Minikube)
    if src_ip.startswith("127.") or dst_ip.startswith("127."):
        return
    if src_ip == "192.168.49.2" and dst_ip == "192.168.49.2":
        return
        
    status = "SYN_SENT" if event.state == 2 else "ESTABLISHED"
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
    
    # Cetak ke layar
    print(f"[{timestamp}] {status:<11} | {src_ip}:{event.sport} -> {dst_ip}:{event.dport}")
    
    # Tulis ke CSV
    with open(CSV_FILE, mode='a', newline='') as file:
        writer = csv.writer(file)
        writer.writerow([timestamp, src_ip, event.sport, dst_ip, event.dport, status, CURRENT_LABEL])

b["ipv4_events"].open_perf_buffer(print_ipv4_event)

# 5. Looping Polling
while True:
    try:
        b.perf_buffer_poll()
    except KeyboardInterrupt:
        print(f"\nPerekaman dihentikan. Data tersimpan di {os.path.abspath(CSV_FILE)}")
        exit()