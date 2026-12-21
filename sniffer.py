#!/usr/bin/env python3
"""Basic network sniffer (CodeAlpha Task 1). Use only on networks you may monitor."""
import argparse

from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, Raw, sniff, wrpcap


def describe(pkt):
    """Return a readable summary of one packet, layer by layer."""
    if ARP in pkt:
        return f"ARP   {pkt[ARP].psrc} -> {pkt[ARP].pdst}"

    if IP in pkt:
        ip = pkt[IP]
    elif IPv6 in pkt:
        ip = pkt[IPv6]
    else:
        return f"OTHER {pkt.summary()}"

    src, dst, proto, extra = ip.src, ip.dst, "IP", ""

    if TCP in pkt:
        proto = "TCP"
        extra = f" flags={pkt[TCP].flags}"
        src, dst = f"{src}:{pkt[TCP].sport}", f"{dst}:{pkt[TCP].dport}"
    elif UDP in pkt:
        proto = "UDP"
        src, dst = f"{src}:{pkt[UDP].sport}", f"{dst}:{pkt[UDP].dport}"
    elif ICMP in pkt:
        proto = "ICMP"
        extra = f" type={pkt[ICMP].type}"

    line = f"{proto:5} {src} -> {dst} len={len(pkt)}{extra}"

    if Raw in pkt:
        data = bytes(pkt[Raw].load)[:64]
        # Replace non-printable bytes so the terminal stays clean
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        line += f"\n      payload: {text}"

    return line


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("-i", "--iface", help="interface, e.g. eth0 or wlan0")
    parser.add_argument("-c", "--count", type=int, default=0, help="0 = until Ctrl+C")
    parser.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 80"')
    parser.add_argument("-w", "--write", help="save packets to a .pcap file")
    args = parser.parse_args()

    print("Sniffing... press Ctrl+C to stop")
    try:
        packets = sniff(iface=args.iface, count=args.count, filter=args.filter,
                        prn=describe, store=bool(args.write))
    except PermissionError:
        raise SystemExit("Permission denied: run with sudo.")

    if args.write:
        wrpcap(args.write, packets)
        print(f"Saved {len(packets)} packets to {args.write}")


if __name__ == "__main__":
    main()
