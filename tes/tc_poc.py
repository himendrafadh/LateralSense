#!/usr/bin/python3
from bcc import BPF
import pyroute2
import time
import sys

# Program C minimal: Hanya increment counter
bpf_text = """
#include <uapi/linux/bpf.h>
#include <uapi/linux/pkt_cls.h>

BPF_ARRAY(pkt_count, u64, 1);

int count_packets(struct __sk_buff *skb) {
    int key = 0;
    u64 *val = pkt_count.lookup(&key);
    if (val) {
        __sync_fetch_and_add(val, 1);
    }
    return TC_ACT_OK;
}
"""

interface = "bridge"

print(f"Mencoba kompilasi dan injeksi TC ke antarmuka: {interface}")
try:
    b = BPF(text=bpf_text)
    fn = b.load_func("count_packets", BPF.SCHED_CLS)
except Exception as e:
    print(f"[ERROR KERNEL] Kompilasi BPF gagal: {e}")
    sys.exit(1)

ip = pyroute2.IPRoute()

# Verifikasi interface terlihat di namespace ini
try:
    idx = ip.link_lookup(ifname=interface)[0]
except IndexError:
    print(f"[ERROR NAMESPACE] Antarmuka '{interface}' tidak ditemukan! nsenter gagal mengikat namespace network.")
    sys.exit(1)

# Injeksi TC qdisc dan filter
try:
    try:
        ip.tc("add", "clsact", idx)
    except pyroute2.netlink.exceptions.NetlinkError as e:
        # Error 17 (File exists) berarti qdisc clsact sudah ada, ini aman diabaikan
        if e.code != 17: raise

    ip.tc("add-filter", "bpf", idx, ":1", fd=fn.fd, name=fn.name,
          parent="ffff:fff2", classid=1, direct_action=True)
    print("\n[SUKSES] Hook TC berhasil terpasang! Menghitung paket...")
    print("-" * 50)
    
except Exception as e:
    print(f"\n[ERROR CAPABILITY] Gagal memasang filter TC: {e}")
    print("Indikasi: Kernel menolak perizinan BPF/TC meskipun menggunakan nsenter.")
    sys.exit(1)

# Looping pembacaan counter
try:
    while True:
        time.sleep(1)
        count = b["pkt_count"][0].value
        print(f"Total paket East-West terdeteksi: {count}")
except KeyboardInterrupt:
    print("\nMembersihkan hook TC...")
finally:
    ip.tc("del", "clsact", idx)
    print("Selesai.")