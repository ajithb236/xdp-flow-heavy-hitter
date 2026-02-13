#!/usr/bin/env python3
import argparse
import signal
import socket
import struct
import sys
import time

from bcc import BPF

BPF_PROGRAM = r"""
#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/udp.h>

struct flow_key {
    u32 src;
    u32 dst;
    u16 sport;
    u16 dport;
    u8 proto;
};

struct flow_stats {
    u64 packets;
    u64 bytes;
};

BPF_HASH(flow_table, struct flow_key, struct flow_stats, 16384);

int flow_monitor(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    u64 pkt_len = (u64)((char *)data_end - (char *)data);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP)
        return XDP_PASS;

    u32 ip_hdr_len = ip->ihl * 4;
    if (ip_hdr_len < sizeof(*ip))
        return XDP_PASS;

    void *l4 = (void *)ip + ip_hdr_len;
    if (l4 > data_end)
        return XDP_PASS;

    struct flow_key key = {};
    key.src = ip->saddr;
    key.dst = ip->daddr;
    key.proto = ip->protocol;

    if (key.proto == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;
        key.sport = tcp->source;
        key.dport = tcp->dest;
    } else {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return XDP_PASS;
        key.sport = udp->source;
        key.dport = udp->dest;
    }

    struct flow_stats init_val = {
        .packets = 1,
        .bytes = pkt_len,
    };

    struct flow_stats *value = flow_table.lookup(&key);
    if (value) {
        __sync_fetch_and_add(&value->packets, 1);
        __sync_fetch_and_add(&value->bytes, pkt_len);
    } else {
        flow_table.update(&key, &init_val);
    }

    return XDP_PASS;
}
"""


def ip4(value):
    return socket.inet_ntop(socket.AF_INET, struct.pack("!I", value))


def proto_name(proto):
    if proto == socket.IPPROTO_TCP:
        return "TCP"
    if proto == socket.IPPROTO_UDP:
        return "UDP"
    return str(proto)


def to_tuple_key(key):
    return (
        int(key.proto),
        int(key.src),
        int(key.dst),
        int(key.sport),
        int(key.dport),
    )


def collect_rows(flow_table, previous):
    rows = []
    current = {}

    for key, value in flow_table.items():
        tuple_key = to_tuple_key(key)
        packets_total = int(value.packets)
        bytes_total = int(value.bytes)
        prev_packets, prev_bytes = previous.get(tuple_key, (0, 0))

        packets_delta = packets_total - prev_packets
        bytes_delta = bytes_total - prev_bytes

        if packets_delta < 0:
            packets_delta = packets_total
        if bytes_delta < 0:
            bytes_delta = bytes_total

        rows.append({
            "proto": tuple_key[0],
            "src": tuple_key[1],
            "dst": tuple_key[2],
            "sport": tuple_key[3],
            "dport": tuple_key[4],
            "packets_total": packets_total,
            "bytes_total": bytes_total,
            "packets_delta": packets_delta,
            "bytes_delta": bytes_delta,
        })
        current[tuple_key] = (packets_total, bytes_total)

    return rows, current


def print_table(rows, top, interval, pps_threshold, bps_threshold):
    rows.sort(key=lambda x: (x["packets_delta"], x["bytes_delta"]), reverse=True)
    top_rows = rows[:top]

    print(f"Top {len(top_rows)} flows (sorted by interval packets):\n")
    print("PROTO SRC:SPORT -> DST:DPORT | delta_pkts delta_bytes | pps bps")
    for row in top_rows:
        pps = row["packets_delta"] / interval if interval > 0 else 0.0
        bps = row["bytes_delta"] / interval if interval > 0 else 0.0
        print(
            f"{proto_name(row['proto'])} "
            f"{ip4(row['src'])}:{socket.ntohs(row['sport'])} -> "
            f"{ip4(row['dst'])}:{socket.ntohs(row['dport'])} "
            f"| {row['packets_delta']:9d} {row['bytes_delta']:11d} "
            f"| {pps:8.1f} {bps:10.1f}"
        )

    hitters = []
    for row in rows:
        pps = row["packets_delta"] / interval if interval > 0 else 0.0
        bps = row["bytes_delta"] / interval if interval > 0 else 0.0
        if pps >= pps_threshold or bps >= bps_threshold:
            hitters.append((row, pps, bps))

    if hitters:
        hitters.sort(key=lambda x: (x[1], x[2]), reverse=True)
        print("\nHeavy hitters:")
        for row, pps, bps in hitters[:top]:
            print(
                f"ALERT {proto_name(row['proto'])} "
                f"{ip4(row['src'])}:{socket.ntohs(row['sport'])} -> "
                f"{ip4(row['dst'])}:{socket.ntohs(row['dport'])} "
                f"pps={pps:.1f} bps={bps:.1f}"
            )
    else:
        print("\nHeavy hitters: none")


def main():
    parser = argparse.ArgumentParser(description="Minimal eBPF XDP flow monitor (Python + BCC)")
    parser.add_argument("-i", "--iface", required=True, help="Network interface to attach XDP (e.g. eth0)")
    parser.add_argument("--interval", type=int, default=2, help="Refresh interval in seconds")
    parser.add_argument("--top", type=int, default=10, help="Show top N flows")
    parser.add_argument("--pps-threshold", type=float, default=200.0, help="Heavy hitter packets/sec threshold")
    parser.add_argument("--bps-threshold", type=float, default=200000.0, help="Heavy hitter bytes/sec threshold")
    args = parser.parse_args()

    if args.interval <= 0:
        print("--interval must be > 0")
        return 1
    if args.top <= 0:
        print("--top must be > 0")
        return 1

    bpf = BPF(text=BPF_PROGRAM)
    fn = bpf.load_func("flow_monitor", BPF.XDP)
    flow_table = bpf.get_table("flow_table")
    prev_snapshot = {}
    attached = False

    stop = False

    def handle_signal(_signum, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    try:
        bpf.attach_xdp(args.iface, fn, 0)
        attached = True
        print(f"Attached XDP program on {args.iface}. Press Ctrl+C to stop.")

        while not stop:
            print("\n" + "=" * 48)
            rows, curr_snapshot = collect_rows(flow_table, prev_snapshot)
            print_table(
                rows=rows,
                top=args.top,
                interval=float(args.interval),
                pps_threshold=args.pps_threshold,
                bps_threshold=args.bps_threshold,
            )
            prev_snapshot = curr_snapshot
            time.sleep(args.interval)
    finally:
        if attached:
            bpf.remove_xdp(args.iface, 0)
            print(f"Detached XDP program from {args.iface}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
