#!/usr/bin/python3
from bcc import BPF
import pyroute2
import time
import sys

# ==============================================================================
# 1. KODE C eBPF (KERNEL SPACE)
# ==============================================================================
bpf_text = """
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/pkt_cls.h>
#include <uapi/linux/in.h>

// Struktur Kunci Agregasi: 5-Tuple
struct flow_key_t {
    u32 ip_1;       // IP terkecil (untuk normalisasi arah)
    u32 ip_2;       // IP terbesar
    u16 port_1;     // Port IP terkecil
    u16 port_2;     // Port IP terbesar
    u8  protocol;
};

// Struktur Metrik Flow (Fitur yang diekstrak)
struct flow_metrics_t {
    u64 packet_count;
    u64 bytes_total;
    u64 first_ts;      // Timestamp paket pertama (untuk kalkulasi durasi)
    u64 last_ts;       // Timestamp paket terakhir (untuk inter-arrival time)
    u8  tcp_flags;     // Akumulasi bitwise flag TCP (SYN, ACK, FIN, dll)
};

// Tabel Hash untuk menyimpan Flow
BPF_HASH(flows, struct flow_key_t, struct flow_metrics_t, 65536);

// Fungsi utama yang dikaitkan ke Traffic Control (TC)
int extract_flow_features(struct __sk_buff *skb) {
    // 1. Ekstraksi Pointer ke Data Paket
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // 2. Parsing Ethernet Header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    // Hanya proses trafik IPv4
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    // 3. Parsing IP Header
    struct iphdr *ip = data + sizeof(struct ethhdr);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;

    // Hanya proses trafik TCP
    if (ip->protocol != IPPROTO_TCP)
        return TC_ACT_OK;

    // 4. Parsing TCP Header
    struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
    if ((void *)(tcp + 1) > data_end)
        return TC_ACT_OK;

    // 5. Normalisasi Arah (Bidirectional Flow)
    // A -> B dan B -> A harus memiliki kunci (flow_key_t) yang persis sama
    struct flow_key_t key = {};
    key.protocol = ip->protocol;
    
    if (ip->saddr < ip->daddr) {
        key.ip_1 = ip->saddr;
        key.ip_2 = ip->daddr;
        key.port_1 = tcp->source;
        key.port_2 = tcp->dest;
    } else {
        key.ip_1 = ip->daddr;
        key.ip_2 = ip->saddr;
        key.port_1 = tcp->dest;
        key.port_2 = tcp->source;
    }

    // 6. Update Metrik di BPF Hash Map
    struct flow_metrics_t *metrics = flows.lookup(&key);
    u64 current_ts = bpf_ktime_get_ns();
    u32 pkt_len = skb->len;
    u8 current_flags = ((u8 *)tcp)[13]; // Posisi byte flag TCP

    if (metrics != NULL) {
        // Flow sudah ada, update nilai
        __sync_fetch_and_add(&metrics->packet_count, 1);
        __sync_fetch_and_add(&metrics->bytes_total, pkt_len);
        metrics->last_ts = current_ts;
        metrics->tcp_flags |= current_flags; // Bitwise OR untuk menggabungkan flag
    } else {
        // Flow baru, inisialisasi nilai
        struct flow_metrics_t new_metrics = {};
        new_metrics.packet_count = 1;
        new_metrics.bytes_total = pkt_len;
        new_metrics.first_ts = current_ts;
        new_metrics.last_ts = current_ts;
        new_metrics.tcp_flags = current_flags;
        flows.update(&key, &new_metrics);
    }

    return TC_ACT_OK;
}
"""

# ==============================================================================
# 2. KODE PYTHON (USERSPACE)
# ==============================================================================
interface = "bridge"

print(f"[*] Mengkompilasi eBPF C code dan memasang ke interface: {interface}...")

import os
import csv
import socket
import struct
from datetime import datetime

# ==============================================================================
# Helper: Konversi IP format Integer dari BPF ke format String (X.X.X.X)
# ==============================================================================
def int_to_ip(ip_int):
    return socket.inet_ntoa(struct.pack("<I", ip_int))

csv_file = "data/dataset.csv"
file_exists = os.path.isfile(csv_file)

print(f"[*] Mengkompilasi eBPF C code dan memasang ke interface: {interface}...")

try:
    b = BPF(text=bpf_text)
    fn = b.load_func("extract_flow_features", BPF.SCHED_CLS)
except Exception as e:
    print(f"[ERROR] Kompilasi BPF gagal: {e}")
    sys.exit(1)

ip_route = pyroute2.IPRoute()

try:
    idx = ip_route.link_lookup(ifname=interface)[0]
except IndexError:
    print(f"[ERROR] Antarmuka '{interface}' tidak ditemukan. Pastikan eksekusi menggunakan nsenter.")
    sys.exit(1)

# Pemasangan Traffic Control Hook (Ingress)
try:
    try:
        ip_route.tc("add", "clsact", idx)
    except pyroute2.netlink.exceptions.NetlinkError as e:
        if e.code != 17: raise # 17 = File exists (Aman diabaikan)

    ip_route.tc("add-filter", "bpf", idx, ":1", fd=fn.fd, name=fn.name,
          parent="ffff:fff2", classid=1, direct_action=True)
    print(f"[SUKSES] Hook TC eBPF terpasang pada interface '{interface}'.")
except Exception as e:
    print(f"[ERROR] Gagal memasang filter TC: {e}")
    sys.exit(1)

# ==============================================================================
# 3. POLLING & FEATURE EXTRACTION (Setiap 10 Detik)
# ==============================================================================
# Definisi 15 Fitur untuk 1D-CNN Model
headers = [
    "timestamp", "ip_src", "ip_dst", "port_src", "port_dst", "protocol",
    "packet_count", "bytes_total", "duration_sec", "mean_inter_arrival_time_ms",
    "flag_syn", "flag_ack", "flag_fin", "flag_rst", "flag_psh", "flag_urg"
]

with open(csv_file, mode='a', newline='') as f:
    writer = csv.writer(f)
    if not file_exists:
        writer.writerow(headers)

print(f"[*] Mengekstrak data ke {csv_file} setiap 10 detik. Tekan Ctrl+C untuk berhenti.")

try:
    while True:
        time.sleep(10)
        flows = b["flows"]
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        records = []

        # Ekstraksi data dari Kernel Space
        for k, v in flows.items():
            # 1. Kalkulasi Fitur Waktu
            duration_ns = v.last_ts - v.first_ts
            duration_sec = duration_ns / 1e9
            
            mean_iat_ms = 0.0
            if v.packet_count > 1:
                # Inter-arrival time rata-rata (waktu / jumlah interval antar paket)
                mean_iat_ms = (duration_ns / (v.packet_count - 1)) / 1e6

            # 2. Ekstraksi TCP Flags (Bitwise AND dari byte ke-13)
            f_fin = 1 if (v.tcp_flags & 0x01) else 0
            f_syn = 1 if (v.tcp_flags & 0x02) else 0
            f_rst = 1 if (v.tcp_flags & 0x04) else 0
            f_psh = 1 if (v.tcp_flags & 0x08) else 0
            f_ack = 1 if (v.tcp_flags & 0x10) else 0
            f_urg = 1 if (v.tcp_flags & 0x20) else 0

            records.append([
                current_time,
                int_to_ip(k.ip_1), int_to_ip(k.ip_2), # IP selalu dinormalisasi (Terkecil -> Terbesar)
                k.port_1, k.port_2,
                k.protocol,
                v.packet_count,
                v.bytes_total,
                round(duration_sec, 6),
                round(mean_iat_ms, 6),
                f_syn, f_ack, f_fin, f_rst, f_psh, f_urg
            ])

        # Penulisan ke CSV
        if records:
            with open(csv_file, mode='a', newline='') as f:
                writer = csv.writer(f)
                writer.writerows(records)
            print(f"[{current_time}] Tersimpan {len(records)} baris flow ke dataset.")
        
        # Bersihkan BPF Map setiap siklus agar dataset merepresentasikan time-window 10 detik
        flows.clear()

except KeyboardInterrupt:
    print("\n[*] Menutup sesi penangkapan data...")
finally:
    # Pembersihan lingkungan kernel secara aman
    ip_route.tc("del", "clsact", idx)
    print("[*] Hook TC dilepas. Selesai.")