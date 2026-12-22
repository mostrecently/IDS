import copy
import csv
import json
import os
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP"}


def proto_name(proto: int) -> str:
    return PROTO_MAP.get(int(proto), str(proto))


DEFAULT_CONFIG = {
    "app": {
        "interface": "",
        "max_alerts_in_memory": 2000,
        "alerts_file": "alerts.json",
        "rules_file": "rules.json",
        "dedup_window_sec": 30,
    },
    "heuristics": {
        "send_to_llm_score": 30,
        "direct_alert_score": 25,
        "port_scan_unique_ports": 15,
        "port_scan_window_sec": 10,
        "syn_flood_rate_per_sec": 40,
        "udp_flood_rate_per_sec": 80,
        "icmp_flood_rate_per_sec": 40,
        "bruteforce_conn_threshold": 12,
        "bruteforce_window_sec": 15,
        "payload_entropy_threshold": 6.8,
        "min_entropy_len": 48,
        "flow_timeout_sec": 60,
        "csv_min_pkts_for_dos": 8,
        "csv_dos_pps_threshold": 500.0,
        "csv_dos_bps_threshold": 250000.0,
        "csv_bruteforce_max_duration_us": 5000000.0,
    },
    "llm": {
        "enabled": True,
        "provider": "ollama",
        "ollama_url": "http://localhost:11434",
        "ollama_model": "qwen2.5:3b",
        "disable_thinking": True,
        "openai_url": "https://api.deepseek.com/v1/chat/completions",
        "openai_model": "deepseek-chat",
        "openai_api_key": "",
        "timeout_sec": 25,
        "cache_size": 256,
        "cache_ttl_sec": 600,
        "max_queue_size": 100,
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def load_config(path: str = "config.json") -> dict:
    if not os.path.exists(path):
        save_config(DEFAULT_CONFIG, path)
        return copy.deepcopy(DEFAULT_CONFIG)
    try:
        with open(path, "r", encoding="utf-8") as f:
            user_cfg = json.load(f)
        return _deep_merge(DEFAULT_CONFIG, user_cfg)
    except Exception:
        return copy.deepcopy(DEFAULT_CONFIG)


def save_config(cfg: dict, path: str = "config.json") -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)


def load_rules(path: str = "rules.json") -> List[dict]:
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_rules(rules: List[dict], path: str = "rules.json") -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rules, f, indent=2, ensure_ascii=False)


@dataclass
class Packet:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    flags: int
    timestamp: float
    payload: bytes = b""
    pkt_len: int = 0


@dataclass
class Flow:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    first_seen: float
    last_seen: float
    fwd_pkts: int = 0
    bwd_pkts: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    syn_cnt: int = 0
    ack_cnt: int = 0
    rst_cnt: int = 0
    fin_cnt: int = 0
    psh_cnt: int = 0
    urg_cnt: int = 0
    payload_sample: bytes = b""
    last_pkt_time: Optional[float] = None
    iat_sum: float = 0.0
    iat_count: int = 0


@dataclass
class Alert:
    timestamp: float
    src_ip: str
    dst_ip: str
    rule_name: str
    details: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    source_mode: str = "live"  # live | pcap | csv
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 6
    rule_ids: List[str] = field(default_factory=list)
    attack_hint: str = "Suspicious"
    risk_score: int = 0
    severity: str = "medium"  # high | medium | low | info
    features_summary: str = ""
    true_label: Optional[str] = None
    # Результаты второго слоя (LLM)
    llm_status: str = "pending"  # pending | done | cached | fallback | disabled | error
    llm_verdict: str = ""        # attack | suspicious | false_positive
    llm_attack_type: str = ""
    llm_confidence: float = 0.0
    llm_explanation: str = ""
    llm_recommendation: str = ""
    llm_latency_ms: float = 0.0
    cache_key: str = ""

    def effective_severity(self) -> str:
        if self.llm_verdict == "false_positive":
            return "info"
        return self.severity

    def to_dict(self) -> dict:
        return asdict(self)


class AlertStore:
    """Потокобезопасное хранилище алертов в памяти с сохранением в JSON."""

    def __init__(self, path: str = "alerts.json", max_items: int = 2000):
        self.path = path
        self.max_items = max_items
        self._lock = threading.RLock()
        self._alerts: List[Alert] = []
        self._by_id: Dict[str, Alert] = {}
        self._dirty = False

    def add(self, alert: Alert) -> Alert:
        with self._lock:
            self._alerts.append(alert)
            self._by_id[alert.id] = alert
            if len(self._alerts) > self.max_items:
                removed = self._alerts.pop(0)
                self._by_id.pop(removed.id, None)
            self._dirty = True
        return alert

    def update_alert(self, alert_id: str, fields: dict) -> Optional[Alert]:
        with self._lock:
            alert = self._by_id.get(alert_id)
            if not alert:
                return None
            for k, v in fields.items():
                if hasattr(alert, k):
                    setattr(alert, k, v)
            self._dirty = True
            return alert

    def get(self, alert_id: str) -> Optional[Alert]:
        with self._lock:
            return self._by_id.get(alert_id)

    def get_all(self) -> List[Alert]:
        with self._lock:
            return list(self._alerts)

    def clear(self) -> None:
        with self._lock:
            self._alerts.clear()
            self._by_id.clear()
            self._dirty = True
        self.save_now()

    def save_if_dirty(self) -> None:
        with self._lock:
            if not self._dirty:
                return
            self.save_now()

    def save_now(self) -> None:
        with self._lock:
            tmp_path = f"{self.path}.tmp"
            data = [a.to_dict() for a in self._alerts]
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
                os.replace(tmp_path, self.path)
                self._dirty = False
            except Exception:
                if os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

    def export_json(self, target_path: str) -> int:
        with self._lock:
            data = [a.to_dict() for a in self._alerts]
        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return len(data)

    def export_csv(self, target_path: str) -> int:
        rows = self.get_all()
        if not rows:
            with open(target_path, "w", newline="", encoding="utf-8-sig") as f:
                f.write("")
            return 0
        fieldnames = [
            "id", "timestamp", "source_mode", "src_ip", "src_port",
            "dst_ip", "dst_port", "protocol", "rule_name", "attack_hint",
            "risk_score", "severity", "true_label", "llm_status",
            "llm_verdict", "llm_attack_type", "llm_confidence",
            "llm_explanation", "llm_recommendation", "llm_latency_ms", "details",
        ]
        with open(target_path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for a in rows:
                d = a.to_dict()
                d["protocol"] = proto_name(a.protocol)
                writer.writerow({k: d.get(k, "") for k in fieldnames})
        return len(rows)


class _HostWindow:
    """Скользящие временные окна по src_ip для поведенческих эвристик."""

    def __init__(self):
        self.pkt_times: deque = deque()
        self.syn_times: deque = deque()
        self.udp_times: deque = deque()
        self.icmp_times: deque = deque()
        self.port_events: deque = deque()  # (timestamp, dst_ip, dst_port)
        self.auth_events: deque = deque()  # (timestamp, dst_port)


class FlowTable:
    """Двусторонняя таблица потоков + статистика по хосту src_ip."""

    def __init__(self, timeout_sec: float = 60.0):
        self.timeout_sec = timeout_sec
        self._lock = threading.RLock()
        self.flows: Dict[Tuple, Flow] = {}
        self.hosts: Dict[str, _HostWindow] = {}

    @staticmethod
    def _bidir_key(src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: int) -> Tuple:
        ep1 = (src_ip, src_port)
        ep2 = (dst_ip, dst_port)
        if ep1 <= ep2:
            return (ep1, ep2, protocol)
        return (ep2, ep1, protocol)

    def reset(self) -> None:
        with self._lock:
            self.flows.clear()
            self.hosts.clear()

    def _trim(self, dq: deque, cutoff: float, is_tuple: bool = False) -> None:
        while dq and ((dq[0][0] if is_tuple else dq[0]) < cutoff):
            dq.popleft()

    def add_packet(self, pkt: Packet, port_window: float = 10.0, auth_window: float = 15.0) -> Tuple[Flow, dict]:
        now = pkt.timestamp
        size = pkt.pkt_len if pkt.pkt_len > 0 else len(pkt.payload)
        key = self._bidir_key(pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol)

        with self._lock:
            flow = self.flows.get(key)
            if flow is None or (now - flow.last_seen) > self.timeout_sec:
                flow = Flow(
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    protocol=pkt.protocol,
                    first_seen=now,
                    last_seen=now,
                )
                self.flows[key] = flow

            is_fwd = (pkt.src_ip == flow.src_ip and pkt.src_port == flow.src_port)

            if flow.last_pkt_time is not None and now >= flow.last_pkt_time:
                flow.iat_sum += (now - flow.last_pkt_time)
                flow.iat_count += 1
            flow.last_pkt_time = now
            flow.last_seen = now

            if is_fwd:
                flow.fwd_pkts += 1
                flow.fwd_bytes += size
            else:
                flow.bwd_pkts += 1
                flow.bwd_bytes += size

            if pkt.payload and len(flow.payload_sample) < 512:
                need = 512 - len(flow.payload_sample)
                flow.payload_sample += pkt.payload[:need]

            if pkt.protocol == 6:
                if pkt.flags & 0x01:
                    flow.fin_cnt += 1
                if pkt.flags & 0x02:
                    flow.syn_cnt += 1
                if pkt.flags & 0x04:
                    flow.rst_cnt += 1
                if pkt.flags & 0x08:
                    flow.psh_cnt += 1
                if pkt.flags & 0x10:
                    flow.ack_cnt += 1
                if pkt.flags & 0x20:
                    flow.urg_cnt += 1

            hw = self.hosts.get(pkt.src_ip)
            if hw is None:
                hw = _HostWindow()
                self.hosts[pkt.src_ip] = hw

            hw.pkt_times.append(now)
            self._trim(hw.pkt_times, now - 5.0)

            if pkt.protocol == 6 and (pkt.flags & 0x02) and not (pkt.flags & 0x10):
                hw.syn_times.append(now)
            self._trim(hw.syn_times, now - 5.0)

            if pkt.protocol == 17:
                hw.udp_times.append(now)
            self._trim(hw.udp_times, now - 5.0)

            if pkt.protocol == 1:
                hw.icmp_times.append(now)
            self._trim(hw.icmp_times, now - 5.0)

            if pkt.protocol in (6, 17) and pkt.dst_port > 0:
                hw.port_events.append((now, pkt.dst_ip, pkt.dst_port))
            self._trim(hw.port_events, now - port_window, is_tuple=True)

            if pkt.protocol == 6 and pkt.dst_port in (21, 22, 23, 80, 443, 8080, 3389):
                if (pkt.flags & 0x02) and not (pkt.flags & 0x10):
                    hw.auth_events.append((now, pkt.dst_port))
            self._trim(hw.auth_events, now - auth_window, is_tuple=True)

            unique_ports = len({(dip, dp) for _, dip, dp in hw.port_events if dip == pkt.dst_ip})
            same_auth_port_cnt = sum(1 for _, dp in hw.auth_events if dp == pkt.dst_port)

            host_ctx = {
                "pkt_rate": len(hw.pkt_times) / 5.0,
                "syn_rate": len(hw.syn_times) / 5.0,
                "udp_rate": len(hw.udp_times) / 5.0,
                "icmp_rate": len(hw.icmp_times) / 5.0,
                "unique_dst_ports": unique_ports,
                "auth_attempts": same_auth_port_cnt,
            }
            return flow, host_ctx

    def cleanup_expired(self, now: Optional[float] = None) -> int:
        ref = now if now is not None else time.time()
        removed = 0
        with self._lock:
            for k in list(self.flows.keys()):
                if (ref - self.flows[k].last_seen) > self.timeout_sec:
                    del self.flows[k]
                    removed += 1
            for ip in list(self.hosts.keys()):
                hw = self.hosts[ip]
                if not hw.pkt_times or (ref - hw.pkt_times[-1]) > self.timeout_sec:
                    del self.hosts[ip]
        return removed