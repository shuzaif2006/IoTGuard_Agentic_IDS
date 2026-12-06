"""Opt-in, metadata-only packet capture for one IoT device and one interface.

This is a classroom demonstration adapter. Its window aggregates are not a
reproduction of CICIoT2023's flow feature extractor; see README.md.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from urllib.parse import urlsplit


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Send metadata summaries for one selected IPv4 device to IoTGuard."
    )
    parser.add_argument("--list-interfaces", action="store_true",
                        help="list capture interfaces and exit")
    parser.add_argument("--interface", help="explicit interface name (from --list-interfaces)")
    parser.add_argument("--device-ip", help="only capture packets to/from this IPv4 address")
    parser.add_argument("--device-id", default="live-iot-device", help="dashboard device label")
    parser.add_argument("--api-url", default="http://127.0.0.1:8081/api/events")
    parser.add_argument("--window-seconds", type=float, default=5.0)
    parser.add_argument("--min-packets", type=int, default=3)
    parser.add_argument("--dry-run", action="store_true",
                        help="capture and print summaries without posting them to the API")
    parser.add_argument("--promisc", action="store_true",
                        help="enable promiscuous capture (needed for some mirrored-port setups)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        from scapy.all import IP, TCP, UDP, conf, get_if_list, sniff
        from scapy.error import Scapy_Exception
    except ImportError:
        print("Scapy is missing. Run: python -m pip install scapy", file=sys.stderr)
        return 2

    # Force Scapy through its libpcap/Npcap sockets on Windows instead of
    # relying on backend auto-detection, which can vary by Python environment.
    conf.use_pcap = True
    try:
        interfaces = get_if_list()
    except (OSError, Scapy_Exception) as exc:
        print(f"Could not enumerate capture interfaces: {exc}. Install Npcap and reopen PowerShell.", file=sys.stderr)
        return 3

    if args.list_interfaces:
        print("Capture interfaces:")
        for interface in interfaces:
            details = next((item for item in conf.ifaces.values()
                            if item.network_name == interface), None)
            if details:
                print(f"  {interface}  ({details.name}; IPv4 {details.ip})")
            else:
                print(f"  {interface}")
        if not interfaces:
            print("No interfaces found. Check the Npcap installation.", file=sys.stderr)
            return 3
        if len(interfaces) == 1 and "loopback" in interfaces[0].lower():
            print("Only loopback is visible. Check that Windows has an active Wi-Fi/Ethernet adapter "
                  "and that Npcap was installed for it.", file=sys.stderr)
        return 0
    if not args.interface or not args.device_ip:
        print("Choose both --interface and --device-ip (use --list-interfaces first).", file=sys.stderr)
        return 2
    if not 0.2 <= args.window_seconds <= 300:
        print("--window-seconds must be between 0.2 and 300.", file=sys.stderr)
        return 2
    if args.min_packets < 1:
        print("--min-packets must be at least 1.", file=sys.stderr)
        return 2

    import ipaddress
    try:
        device_ip = str(ipaddress.IPv4Address(args.device_ip))
    except ipaddress.AddressValueError:
        print("--device-ip must be an IPv4 address.", file=sys.stderr)
        return 2

    if args.interface not in interfaces:
        print("Interface not found. Run --list-interfaces and copy an exact name.", file=sys.stderr)
        return 2

    parsed_api_url = urlsplit(args.api_url)
    if (parsed_api_url.scheme != "http" or parsed_api_url.hostname not in {"127.0.0.1", "localhost", "::1"}
            or not parsed_api_url.path):
        print("For privacy, --api-url must be a local HTTP URL such as http://127.0.0.1:8081/api/events.",
              file=sys.stderr)
        return 2
    health_url = f"{parsed_api_url.scheme}://{parsed_api_url.netloc}/api/health"
    try:
        with urlopen(health_url, timeout=5) as response:
            health = json.loads(response.read().decode("utf-8"))
        if health.get("status") != "ok" or not health.get("model_loaded"):
            print(f"IoTGuard is reachable but not ready: {health}", file=sys.stderr)
            return 3
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"IoTGuard API is not ready at {health_url}: {exc}. Start the web app first.", file=sys.stderr)
        return 3

    bpf = f"ip host {device_ip}"
    print(f"Capturing metadata for {device_ip} on {args.interface}; Ctrl+C stops.")
    print("No packet payloads or PCAP files are retained. Use only on an authorized network.")

    try:
        while True:
            packets = []
            try:
                sniff(iface=args.interface, filter=bpf, promisc=args.promisc,
                      timeout=args.window_seconds,
                      store=False, prn=packets.append)
            except PermissionError:
                print("Capture permission denied. Install Npcap and run PowerShell as Administrator.", file=sys.stderr)
                return 3
            except OSError as exc:
                print(f"Capture failed: {exc}. On Windows, install Npcap and check the interface name.", file=sys.stderr)
                return 3
            except Scapy_Exception as exc:
                print(f"Capture backend error: {exc}. Check Npcap and try an elevated PowerShell window.",
                      file=sys.stderr)
                return 3

            event = summarize_window(packets, IP, TCP, UDP, args.device_ip,
                                     args.device_id, args.window_seconds, args.min_packets)
            if event is None:
                print(f"{datetime.now().astimezone():%H:%M:%S}  no window sent ({len(packets)} matching packets)")
                continue
            if args.dry_run:
                print(json.dumps(event, indent=2))
                continue
            try:
                request = Request(args.api_url, data=json.dumps(event).encode("utf-8"),
                                  headers={"Content-Type": "application/json"}, method="POST")
                # A flagged event can invoke the bounded LLM investigation;
                # allow that API response to finish before treating it as lost.
                with urlopen(request, timeout=120) as response:
                    result = json.loads(response.read().decode("utf-8"))
                print(f"{event['scenario']} · {len(packets)} packets · "
                      f"prediction={result.get('prediction')} · "
                      f"attack_probability={result.get('probability', result.get('attack_probability'))}")
            except HTTPError as exc:
                print(f"IoTGuard API returned HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')[:300]}", file=sys.stderr)
            except (URLError, TimeoutError, json.JSONDecodeError) as exc:
                print(f"Could not reach IoTGuard API at {args.api_url}: {exc}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nCapture stopped.")
        return 0


def summarize_window(packets, IP, TCP, UDP, device_ip: str, device_id: str,
                     duration: float, min_packets: int) -> dict | None:
    """Create approximate CIC-shaped aggregates from metadata in one window."""
    rows = []
    for packet in packets:
        if IP not in packet:
            continue
        ip = packet[IP]
        if device_ip not in (ip.src, ip.dst):
            continue
        proto = int(ip.proto)
        flags = {"fin": 0.0, "syn": 0.0, "rst": 0.0, "psh": 0.0, "ack": 0.0}
        if TCP in packet:
            tcp_flags = int(packet[TCP].flags)
            flags = {"fin": float(bool(tcp_flags & 0x01)),
                     "syn": float(bool(tcp_flags & 0x02)),
                     "rst": float(bool(tcp_flags & 0x04)),
                     "psh": float(bool(tcp_flags & 0x08)),
                     "ack": float(bool(tcp_flags & 0x10))}
        elif UDP in packet:
            proto = 17
        rows.append({"time": float(packet.time), "length": float(len(ip)),
                     "header": float(int(ip.ihl or 5) * 4), "ttl": float(ip.ttl),
                     "proto": proto, **flags})

    if len(rows) < min_packets:
        return None
    rows.sort(key=lambda row: row["time"])
    gaps = [max(0.0, b["time"] - a["time"]) for a, b in zip(rows, rows[1:])]
    mean = lambda key: sum(row[key] for row in rows) / len(rows)
    protocol = Counter(row["proto"] for row in rows).most_common(1)[0][0]
    return {
        "device_id": device_id,
        "scenario": f"live capture · {device_ip} · {len(rows)} packets",
        "header_length": mean("header"),
        "protocol_type": float(protocol),
        "time_to_live": mean("ttl"),
        "rate": len(rows) / duration,
        "fin_flag_number": mean("fin"),
        "syn_flag_number": mean("syn"),
        "rst_flag_number": mean("rst"),
        "psh_flag_number": mean("psh"),
        "ack_flag_number": mean("ack"),
        "total_size": mean("length"),
        "inter_arrival_time": sum(gaps) / len(gaps) if gaps else 0.0,
        "label": None,
    }


if __name__ == "__main__":
    raise SystemExit(main())
