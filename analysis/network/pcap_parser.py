"""Scapy-based PCAP parser extracting flows, DNS queries, HTTP metadata, and timing stats."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import scapy
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Raw
from scapy.utils import rdpcap

_SUSPICIOUS_PORTS = frozenset({1337, 4444, 5555, 6667, 8443, 9001, 9050, 31337})
_HTTP_REQ_RE = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+([^\s]+)\s+HTTP/1\.[01]\r\n(.*)",
    re.DOTALL,
)
_HOST_HDR_RE = re.compile(rb"(?im)^Host:\s*([^\r\n]+)")


@dataclass(frozen=True)
class NetworkFindingDraft:
    """Normalized network finding before NW-XXXX ID assignment."""

    source_tool: str
    severity: str
    category: str
    title: str
    evidence: dict[str, Any] = field(default_factory=dict)
    untrusted_text: str = ""


@dataclass(frozen=True)
class PcapAnalysisResult:
    """Structured output of parsing a PCAP file."""

    scapy_version: str
    pcap_sha256: str
    total_packets: int
    flows: list[dict[str, Any]]
    dns_queries: list[dict[str, Any]]
    http_requests: list[dict[str, Any]]
    suspicious_ports: list[int]
    findings: list[NetworkFindingDraft]


def parse_pcap(pcap_path: Path) -> PcapAnalysisResult:
    """Parse a PCAP file with scapy into structured flows, DNS, HTTP, and findings."""
    version = getattr(scapy, "__version__", "unknown")
    raw_bytes = pcap_path.read_bytes()
    pcap_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    packets = rdpcap(str(pcap_path))
    flow_map: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    dns_queries: list[dict[str, Any]] = []
    http_requests: list[dict[str, Any]] = []
    suspicious_ports: set[int] = set()

    for pkt in packets:
        ts = float(getattr(pkt, "time", 0.0))
        src_ip = ""
        dst_ip = ""
        if pkt.haslayer(IP):
            src_ip = str(pkt[IP].src)
            dst_ip = str(pkt[IP].dst)
        elif pkt.haslayer(IPv6):
            src_ip = str(pkt[IPv6].src)
            dst_ip = str(pkt[IPv6].dst)

        proto = ""
        dst_port = 0
        if pkt.haslayer(TCP):
            proto = "TCP"
            dst_port = int(pkt[TCP].dport)
        elif pkt.haslayer(UDP):
            proto = "UDP"
            dst_port = int(pkt[UDP].dport)

        if proto and dst_ip:
            key = (proto, src_ip, dst_ip, dst_port)
            entry = flow_map.get(key)
            if entry is None:
                entry = {
                    "proto": proto,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "packet_count": 0,
                    "byte_count": 0,
                    "timestamps": [],
                }
                flow_map[key] = entry
            entry["packet_count"] += 1
            entry["byte_count"] += len(pkt)
            if len(entry["timestamps"]) < 500:
                entry["timestamps"].append(round(ts, 6))

            if dst_port in _SUSPICIOUS_PORTS:
                suspicious_ports.add(dst_port)

        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and int(pkt[DNS].qr) == 0:
            qname_raw = pkt[DNSQR].qname
            qname = (
                qname_raw.decode("utf-8", errors="replace").rstrip(".")
                if isinstance(qname_raw, bytes)
                else str(qname_raw).rstrip(".")
            )
            dns_queries.append(
                {
                    "qname": qname[:255],
                    "qtype": int(pkt[DNSQR].qtype),
                    "timestamp": round(ts, 6),
                }
            )

        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload: bytes = bytes(pkt[Raw].load)
            m = _HTTP_REQ_RE.match(payload)
            if m:
                method = m.group(1).decode("ascii", errors="replace")
                path = m.group(2).decode("utf-8", errors="replace")[:512]
                host_m = _HOST_HDR_RE.search(m.group(3))
                host = host_m.group(1).decode("utf-8", errors="replace")[:255] if host_m else ""
                http_requests.append(
                    {
                        "method": method,
                        "host": host,
                        "path": path,
                        "timestamp": round(ts, 6),
                    }
                )

    flows = list(flow_map.values())
    findings: list[NetworkFindingDraft] = []

    if dns_queries:
        unique_domains = sorted({q["qname"] for q in dns_queries if q["qname"]})
        findings.append(
            NetworkFindingDraft(
                source_tool="pcap_parser",
                severity="info",
                category="network:dns",
                title=(
                    f"Captured {len(dns_queries)} DNS query(s) "
                    f"across {len(unique_domains)} domain(s)"
                ),
                evidence={"query_count": len(dns_queries), "domains": unique_domains[:25]},
                untrusted_text=", ".join(unique_domains[:25]),
            )
        )

    if http_requests:
        sample_urls = [f"{r['method']} {r['host']}{r['path']}" for r in http_requests[:15]]
        findings.append(
            NetworkFindingDraft(
                source_tool="pcap_parser",
                severity="low",
                category="network:http",
                title=f"Captured {len(http_requests)} cleartext HTTP request(s)",
                evidence={"request_count": len(http_requests), "sample": sample_urls},
                untrusted_text="\n".join(sample_urls),
            )
        )

    if suspicious_ports:
        findings.append(
            NetworkFindingDraft(
                source_tool="pcap_parser",
                severity="medium",
                category="network:suspicious_port",
                title=f"Traffic observed to suspicious port(s): {sorted(suspicious_ports)}",
                evidence={"ports": sorted(suspicious_ports)},
            )
        )

    return PcapAnalysisResult(
        scapy_version=version,
        pcap_sha256=pcap_sha256,
        total_packets=len(packets),
        flows=flows,
        dns_queries=dns_queries,
        http_requests=http_requests,
        suspicious_ports=sorted(suspicious_ports),
        findings=findings,
    )
