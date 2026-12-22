import math
import re
import threading
import time
from collections import Counter
from typing import Dict, List, Optional, Tuple

from common import Alert, Flow, Packet, proto_name


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def score_to_severity(score: int) -> str:
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def _safe_float(val, default: float = 0.0) -> float:
    try:
        x = float(val)
        return x if math.isfinite(x) else default
    except (TypeError, ValueError):
        return default


def _safe_int(val, default: int = 0) -> int:
    return int(round(_safe_float(val, float(default))))


class HeuristicEngine:
    """Первый слой IDS: сигнатурные и поведенческие эвристики."""

    def __init__(self, rules: List[dict], config: dict):
        self._lock = threading.RLock()
        self.rules: List[dict] = []
        self._compiled: List[Tuple[dict, Optional[re.Pattern]]] = []
        self.hcfg: dict = {}
        self.dedup_window: float = 30.0
        self._dedup: Dict[Tuple, float] = {}
        self.stats = {
            "events_total": 0,
            "passed_clean": 0,
            "flagged": 0,
            "dedup_skipped": 0,
            "sent_to_llm": 0,
        }
        self.reload(rules, config)

    def reload(self, rules: List[dict], config: dict) -> None:
        with self._lock:
            self.rules = list(rules)
            self.hcfg = dict(config.get("heuristics", {}))
            self.dedup_window = float(config.get("app", {}).get("dedup_window_sec", 30.0))
            self._compiled = []
            for r in self.rules:
                if not r.get("enabled", True):
                    continue
                if r.get("type") == "regex":
                    try:
                        pat = re.compile(r.get("pattern", ""))
                    except re.error:
                        pat = None
                    self._compiled.append((r, pat))
                else:
                    self._compiled.append((r, None))

    def reset_stats(self) -> None:
        with self._lock:
            for k in self.stats:
                self.stats[k] = 0
            self._dedup.clear()

    def _is_duplicate(self, key: Tuple, now: float) -> bool:
        last = self._dedup.get(key)
        if last is not None and (now - last) < self.dedup_window:
            return True
        self._dedup[key] = now
        if len(self._dedup) > 10000:
            cutoff = now - self.dedup_window
            self._dedup = {k: v for k, v in self._dedup.items() if v >= cutoff}
        return False

    def evaluate_packet(self, pkt: Packet, flow: Flow, host_ctx: dict, mode: str = "live") -> Optional[Alert]:
        with self._lock:
            self.stats["events_total"] += 1
            hcfg = self.hcfg
            compiled = self._compiled

        total_score = 0
        rule_ids: List[str] = []
        reasons: List[str] = []
        attack_hint = "Suspicious"
        max_rule_score = 0

        pname = proto_name(pkt.protocol)
        text = pkt.payload.decode("latin-1", errors="ignore") if pkt.payload else ""

        # 1) Сигнатурные правила из rules.json
        for rule, regex in compiled:
            r_proto = str(rule.get("protocol", "")).upper()
            if r_proto and r_proto not in ("ANY", pname):
                continue
            ports = rule.get("ports") or []
            if ports and (pkt.dst_port not in ports and pkt.src_port not in ports):
                continue

            matched = False
            rtype = rule.get("type", "regex")
            if rtype == "regex" and regex and text:
                if regex.search(text):
                    matched = True
            elif rtype == "port" and pkt.dst_port in ports:
                matched = True

            if matched:
                sc = int(rule.get("score", 40))
                total_score += sc
                rule_ids.append(rule.get("id", "SIG"))
                reasons.append(rule.get("name", "Signature match"))
                if sc >= max_rule_score:
                    max_rule_score = sc
                    attack_hint = rule.get("attack_hint", attack_hint)

        # 2) Поведенческие эвристики по окну src_ip
        port_thr = int(hcfg.get("port_scan_unique_ports", 15))
        if host_ctx["unique_dst_ports"] >= port_thr:
            sc = 60
            total_score += sc
            rule_ids.append("BEH-SCAN-01")
            reasons.append(f"Сканирование портов: {host_ctx['unique_dst_ports']} уник. портов")
            if sc >= max_rule_score:
                max_rule_score = sc
                attack_hint = "PortScan"

        syn_thr = float(hcfg.get("syn_flood_rate_per_sec", 40))
        if host_ctx["syn_rate"] >= syn_thr:
            sc = 70
            total_score += sc
            rule_ids.append("BEH-SYN-01")
            reasons.append(f"SYN-флуд: {host_ctx['syn_rate']:.1f} SYN/с")
            if sc >= max_rule_score:
                max_rule_score = sc
                attack_hint = "DoS/DDoS SYN-Flood"

        udp_thr = float(hcfg.get("udp_flood_rate_per_sec", 80))
        if pkt.protocol == 17 and host_ctx["udp_rate"] >= udp_thr:
            sc = 65
            total_score += sc
            rule_ids.append("BEH-UDP-01")
            reasons.append(f"UDP-флуд: {host_ctx['udp_rate']:.1f} pkt/с")
            if sc >= max_rule_score:
                max_rule_score = sc
                attack_hint = "DDoS UDP-Flood"

        icmp_thr = float(hcfg.get("icmp_flood_rate_per_sec", 40))
        if pkt.protocol == 1 and host_ctx["icmp_rate"] >= icmp_thr:
            sc = 60
            total_score += sc
            rule_ids.append("BEH-ICMP-01")
            reasons.append(f"ICMP-флуд: {host_ctx['icmp_rate']:.1f} pkt/с")
            if sc >= max_rule_score:
                max_rule_score = sc
                attack_hint = "ICMP-Flood"

        bf_thr = int(hcfg.get("bruteforce_conn_threshold", 12))
        if host_ctx["auth_attempts"] >= bf_thr:
            sc = 55
            total_score += sc
            rule_ids.append("BEH-BF-01")
            if pkt.dst_port == 22:
                attack_hint = "SSH-Bruteforce"
            elif pkt.dst_port == 21:
                attack_hint = "FTP-BruteForce"
            elif pkt.dst_port in (80, 443, 8080):
                attack_hint = "Brute Force -Web"
            else:
                attack_hint = "BruteForce"
            reasons.append(f"Частые попытки подключения к порту {pkt.dst_port}: {host_ctx['auth_attempts']}")
            max_rule_score = max(max_rule_score, sc)

        # 3) Аномальная энтропия нешифрованного payload
        min_len = int(hcfg.get("min_entropy_len", 48))
        ent_thr = float(hcfg.get("payload_entropy_threshold", 6.8))
        if pkt.dst_port not in (443, 22, 8443, 993, 995) and pkt.src_port not in (443, 22, 8443):
            if len(pkt.payload) >= min_len:
                ent = shannon_entropy(pkt.payload)
                if ent >= ent_thr:
                    sc = 32
                    total_score += sc
                    rule_ids.append("BEH-ENT-01")
                    reasons.append(f"Высокая энтропия payload ({ent:.2f} бит/байт) на порту {pkt.dst_port}")
                    if sc > max_rule_score:
                        max_rule_score = sc
                        attack_hint = "Infilteration / Obfuscated Payload"

        # 4) Недопустимые комбинации TCP-флагов
        if pkt.protocol == 6:
            f = pkt.flags
            if (f & 0x02) and (f & 0x01):
                total_score += 55
                rule_ids.append("BEH-FLAG-01")
                reasons.append("Аномальные TCP-флаги SYN+FIN")
                attack_hint = "PortScan / SYN-FIN"
            elif (f & 0x01) and (f & 0x08) and (f & 0x20):
                total_score += 55
                rule_ids.append("BEH-FLAG-02")
                reasons.append("Аномальный Xmas-скан (FIN+PSH+URG)")
                attack_hint = "PortScan / Xmas"
            elif f == 0:
                total_score += 45
                rule_ids.append("BEH-FLAG-03")
                reasons.append("Аномальный Null-скан (TCP flags=0)")
                attack_hint = "PortScan / Null"

        total_score = min(100, total_score)
        direct_thr = int(hcfg.get("direct_alert_score", 25))
        if total_score < direct_thr:
            with self._lock:
                self.stats["passed_clean"] += 1
            return None

        dedup_key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port, tuple(sorted(set(rule_ids))))
        if self._is_duplicate(dedup_key, pkt.timestamp):
            with self._lock:
                self.stats["dedup_skipped"] += 1
            return None

        dur = max(flow.last_seen - flow.first_seen, 0.001)
        payload_preview = "".join(ch if 32 <= ord(ch) <= 126 else "." for ch in text[:140])
        summary = (
            f"Proto={pname}, Port={pkt.src_port}->{pkt.dst_port}, Flags=0x{pkt.flags:02x}, "
            f"FlowDur={dur:.2f}s, Fwd={flow.fwd_pkts}pkts/{flow.fwd_bytes}B, "
            f"Bwd={flow.bwd_pkts}pkts/{flow.bwd_bytes}B, PktRate={host_ctx['pkt_rate']:.1f}/s, "
            f"SynRate={host_ctx['syn_rate']:.1f}/s, UniqPorts={host_ctx['unique_dst_ports']}, "
            f"AuthBurst={host_ctx['auth_attempts']}"
        )
        if payload_preview:
            summary += f", Payload='{payload_preview}'"

        cache_key = f"{mode}|{pname}|{pkt.dst_port}|{','.join(sorted(set(rule_ids)))}"

        with self._lock:
            self.stats["flagged"] += 1

        return Alert(
            timestamp=pkt.timestamp,
            source_mode=mode,
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            src_port=pkt.src_port,
            dst_port=pkt.dst_port,
            protocol=pkt.protocol,
            rule_name=f"HEUR: {attack_hint}",
            rule_ids=sorted(set(rule_ids)),
            attack_hint=attack_hint,
            risk_score=total_score,
            severity=score_to_severity(total_score),
            details="; ".join(reasons),
            features_summary=summary,
            cache_key=cache_key,
        )

    def evaluate_csv_row(self, row: dict, row_index: int) -> Optional[Alert]:
        """Эвристики по потоковым признакам CSE-CIC-IDS2018 (80 колонок)."""
        true_label = str(row.get("Label", "")).strip()
        if true_label.lower() == "label" or str(row.get("Dst Port", "")).strip().lower() == "dst port":
            return None

        with self._lock:
            self.stats["events_total"] += 1
            hcfg = self.hcfg

        dst_port = _safe_int(row.get("Dst Port", 0))
        proto = _safe_int(row.get("Protocol", 6))
        flow_dur = _safe_float(row.get("Flow Duration", 0))
        tot_fwd = _safe_int(row.get("Tot Fwd Pkts", 0))
        tot_bwd = _safe_int(row.get("Tot Bwd Pkts", 0))
        len_fwd = _safe_float(row.get("TotLen Fwd Pkts", 0))
        len_bwd = _safe_float(row.get("TotLen Bwd Pkts", 0))
        flow_bps = _safe_float(row.get("Flow Byts/s", 0))
        flow_pps = _safe_float(row.get("Flow Pkts/s", 0))
        fwd_pps = _safe_float(row.get("Fwd Pkts/s", 0))
        iat_mean = _safe_float(row.get("Flow IAT Mean", 0))
        iat_std = _safe_float(row.get("Flow IAT Std", 0))
        pkt_len_mean = _safe_float(row.get("Pkt Len Mean", 0))
        pkt_len_max = _safe_float(row.get("Pkt Len Max", 0))
        syn_cnt = _safe_int(row.get("SYN Flag Cnt", 0))
        rst_cnt = _safe_int(row.get("RST Flag Cnt", 0))
        fin_cnt = _safe_int(row.get("FIN Flag Cnt", 0))
        psh_cnt = _safe_int(row.get("PSH Flag Cnt", 0))
        ack_cnt = _safe_int(row.get("ACK Flag Cnt", 0))
        init_fwd_win = _safe_int(row.get("Init Fwd Win Byts", 0))
        down_up = _safe_float(row.get("Down/Up Ratio", 0))

        total_score = 0
        rule_ids: List[str] = []
        reasons: List[str] = []
        attack_hint = "Suspicious"
        max_sc = 0

        def add_hit(rid: str, sc: int, reason: str, hint: str) -> None:
            nonlocal total_score, attack_hint, max_sc
            total_score += sc
            rule_ids.append(rid)
            reasons.append(reason)
            if sc >= max_sc:
                max_sc = sc
                attack_hint = hint

        # Brute Force (FTP / SSH)
        bf_dur_max = float(hcfg.get("csv_bruteforce_max_duration_us", 15_000_000.0))
        if dst_port == 21 and (syn_cnt > 0 or rst_cnt > 0 or (tot_fwd <= 8 and tot_bwd <= 8 and flow_dur <= bf_dur_max)):
            add_hit("CSV-FTP-BF", 55, "Короткий/повторяющийся FTP-поток (порт 21)", "FTP-BruteForce")
        elif dst_port == 22:
            if rst_cnt > 0 or (flow_dur <= bf_dur_max and (tot_fwd >= 3 or syn_cnt > 0 or flow_bps > 1500)):
                add_hit("CSV-SSH-BF", 55, "Характерный SSH Brute-Force профиль (порт 22)", "SSH-Bruteforce")
            elif tot_fwd >= 1 and tot_bwd <= 1 and flow_dur < 1_000_000:
                add_hit("CSV-SSH-PROBE", 40, "Аномально короткий SSH-пробник", "SSH-Bruteforce")

        # DoS / DDoS
        min_pkts_dos = int(hcfg.get("csv_min_pkts_for_dos", 8))
        dos_pps = float(hcfg.get("csv_dos_pps_threshold", 500.0))
        dos_bps = float(hcfg.get("csv_dos_bps_threshold", 250000.0))

        if (tot_fwd + tot_bwd) >= min_pkts_dos and (flow_pps >= dos_pps or fwd_pps >= dos_pps * 0.8):
            add_hit("CSV-DOS-PPS", 65, f"Экстремальная частота пакетов ({flow_pps:.0f} pkt/s)", "DoS/DDoS")

        if flow_bps >= dos_bps and (tot_fwd + tot_bwd) >= min_pkts_dos:
            add_hit("CSV-DOS-BPS", 50, f"Аномально высокая пропускная способность ({flow_bps:.0f} B/s)", "DoS/DDoS")

        # Slowloris / GoldenEye / LOIC HTTP (откалибровано по профилям HTTP-флуда)
        if dst_port == 80:
            if flow_dur >= 15_000_000 and tot_fwd >= 2 and flow_pps <= 1.0 and len_bwd <= 100:
                add_hit("CSV-DOS-SLOW", 60, "Сверхдлинный медленный HTTP-поток без ответа (Slowloris)", "DoS attacks-Slowloris")
            elif rst_cnt >= 1 and tot_fwd <= 8 and tot_bwd <= 8 and len_fwd <= 250 and flow_dur >= 100_000:
                add_hit("CSV-DDOS-LOIC", 60, "Короткий HTTP-запрос с принудительным сбросом RST (LOIC-HTTP)", "DDoS attacks-LOIC-HTTP")
            elif 3_000_000 <= flow_dur < 60_000_000 and tot_fwd >= 3 and 1 <= tot_bwd <= 6 and flow_pps <= 5.0 and len_fwd >= 150:
                add_hit("CSV-DOS-GE", 50, "Медленный HTTP-поток с крупным запросом (GoldenEye)", "DoS attacks-GoldenEye")
            elif tot_fwd >= 5 and tot_bwd == 0 and syn_cnt >= 1:
                add_hit("CSV-DOS-ONEWAY", 55, "Односторонний HTTP-поток без ответа сервера", "DDoS attacks-LOIC-HTTP")

        # Web Attacks
        if dst_port in (80, 443, 8080) and psh_cnt >= 2 and ack_cnt >= 2:
            if tot_fwd >= 6 and tot_bwd >= 4 and len_fwd > 800 and 10_000 < flow_dur < 10_000_000:
                if down_up <= 1.5 and pkt_len_mean >= 150:
                    add_hit("CSV-WEB-ATK", 35, "Подозрительный HTTP POST/payload профиль (возможна Web-атака)", "Web Attack")

        # Botnet
        if dst_port in (8080, 4444, 5555, 6667, 1337, 31337, 9001):
            add_hit("CSV-BOT-PORT", 45, f"Поток на типичный ботнет/C2 порт {dst_port}", "Bot")
        elif tot_fwd >= 3 and tot_bwd >= 2 and iat_mean > 100_000 and iat_std < (0.05 * iat_mean) and dst_port > 1024:
            add_hit("CSV-BOT-BEACON", 35, "Регулярные периодические пакеты (признак C2-маяка)", "Bot")

        # Infiltration / скан
        if tot_fwd >= 1 and tot_bwd == 0 and syn_cnt >= 1 and init_fwd_win in (0, 29200, 1024, 2048):
            if dst_port not in (80, 443, 53, 123):
                add_hit("CSV-INFIL-PROBE", 32, f"Одиночный SYN-зонд на порт {dst_port} (win={init_fwd_win})", "Infilteration")

        # Конфликт флагов
        if syn_cnt > 0 and fin_cnt > 0 and rst_cnt > 0:
            add_hit("CSV-FLAG-ANOM", 40, "Конфликт TCP-флагов SYN+FIN+RST в одном потоке", "Infilteration")

        total_score = min(100, total_score)
        direct_thr = int(hcfg.get("direct_alert_score", 25))
        if total_score < direct_thr:
            with self._lock:
                self.stats["passed_clean"] += 1
            return None

        bucket_pps = "high" if flow_pps > 500 else ("med" if flow_pps > 50 else "low")
        bucket_bwd = "b0" if tot_bwd == 0 else ("blow" if tot_bwd <= 2 else "bnorm")
        bucket_rst = "rst" if rst_cnt > 0 else "norst"
        cache_key = f"csv|{proto}|{dst_port}|{bucket_pps}|{bucket_bwd}|{bucket_rst}|{','.join(sorted(set(rule_ids)))}"

        summary = (
            f"Proto={proto_name(proto)}, DstPort={dst_port}, FlowDur={flow_dur / 1000:.1f}ms, "
            f"Fwd={tot_fwd}pkts/{len_fwd:.0f}B, Bwd={tot_bwd}pkts/{len_bwd:.0f}B, "
            f"PPS={flow_pps:.1f}, BPS={flow_bps:.1f}, PktLenAvg={pkt_len_mean:.1f}, "
            f"Flags(SYN={syn_cnt},RST={rst_cnt},FIN={fin_cnt},PSH={psh_cnt},ACK={ack_cnt}), "
            f"IAT_mean={iat_mean:.0f}us, IAT_std={iat_std:.0f}us, DownUp={down_up:.2f}"
        )

        with self._lock:
            self.stats["flagged"] += 1

        return Alert(
            timestamp=time.time(),
            source_mode="csv",
            src_ip=f"CSV_Flow_{row_index}",
            dst_ip="Target",
            src_port=0,
            dst_port=dst_port,
            protocol=proto,
            rule_name=f"HEUR: {attack_hint}",
            rule_ids=sorted(set(rule_ids)),
            attack_hint=attack_hint,
            risk_score=total_score,
            severity=score_to_severity(total_score),
            details="; ".join(reasons),
            features_summary=summary,
            true_label=true_label if true_label else None,
            cache_key=cache_key,
        )