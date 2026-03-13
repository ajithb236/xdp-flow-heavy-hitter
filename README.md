# xdp-heavy-hitter-monitor

A small eBPF project that watches network flows at XDP level.
It tracks TCP and UDP flows and prints top active flows.
It also flags heavy hitters based on packet rate or byte rate.

## What it does

- Attaches an XDP eBPF program on a network interface
- Parses IPv4 TCP and UDP packets
- Tracks 5-tuple flow stats in a BPF hash map
- Prints top N flows every few seconds
- Prints heavy hitter alerts when threshold is crossed

## File

- user/flow_monitor.py

## Requirements (Linux)

- Python 3
- BCC
- Linux headers
- Root access

Ubuntu example:

```bash
sudo apt update
sudo apt install -y python3 python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
```

## Run

```bash
sudo python3 user/flow_monitor.py -i eth0 --top 10 --interval 2 --pps-threshold 200 --bps-threshold 200000
```

Change `eth0` to your interface.

## Limitations

- IPv4 only (no IPv6 parsing)
- No VLAN parsing
- Tracks TCP/UDP only
- Flow table is in-memory and resets when the program stops
- Current output is terminal-only (no file export)

## Why this project

This project is meant to show practical eBPF basics:

- safe packet parsing in kernel
- map-based counters
- userspace monitoring logic
- simple traffic analysis with thresholds
