import csv
import threading
import time
from typing import Callable, List, Optional, Tuple

from scapy.all import ICMP, IP, IPv6, PcapReader, Raw, TCP, UDP, conf, get_if_list, sniff

from common import Alert, AlertStore, FlowTable, Packet
from heuristics import HeuristicEngine
from llm_analyzer import LLMAnalyzer


def list_interfaces() -> List[Tuple[str, str]]:
    """Возвращает список (отображаемое имя, значение iface) для Windows/Linux."""
    items: List[Tuple[str, str]] = [("По умолчанию (авто)", "")]
    try:
        ifaces_obj = getattr(conf, "ifaces", None)
        if ifaces_obj and hasattr(ifaces_obj, "values"):
            seen = set()
            for iface in ifaces_obj.values():
                name = getattr(iface, "description", "") or getattr(iface, "name", "")
                val = getattr(iface, "name", "") or name
                if not val or val in seen:
                    continue
                seen.add(val)
                label = name if len(name) <= 55 else name[:52] + "..."
                items.append((label, val))
            if len(items) > 1:
                return items
    except Exception:
        pass

    try:
        for name in get_if_list():
            items.append((name, name))
    except Exception:
        pass
    return items


def extract_packet(pkt, ts: Optional[float] = None) -> Optional[Packet]:
    if IP in pkt:
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        protocol = int(pkt[IP].proto)
        pkt_len = int(getattr(pkt[IP], "len", len(pkt)) or len(pkt))
    elif IPv6 in pkt:
        src_ip = pkt[IPv6].src
        dst_ip = pkt[IPv6].dst
        protocol = int(pkt[IPv6].nh)
        pkt_len = len(pkt)
    else:
        return None

    if TCP in pkt:
        src_port = int(pkt[TCP].sport)
        dst_port = int(pkt[TCP].dport)
        flags = int(pkt[TCP].flags)
    elif UDP in pkt:
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)
        flags = 0
    elif ICMP in pkt:
        src_port = 0
        dst_port = 0
        flags = 0
    else:
        src_port = 0
        dst_port = 0
        flags = 0

    payload = bytes(pkt[Raw].load)[:512] if Raw in pkt else b""
    pkt_ts = float(ts) if ts is not None else float(getattr(pkt, "time", time.time()))
    return Packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        flags=flags,
        timestamp=pkt_ts,
        payload=payload,
        pkt_len=pkt_len,
    )


class PacketSniffer:
    """Живой перехват сетевых пакетов."""

    def __init__(
        self,
        flow_table: FlowTable,
        heuristics: HeuristicEngine,
        alert_store: AlertStore,
        llm_analyzer: LLMAnalyzer,
        on_alert: Optional[Callable[[Alert], None]] = None,
        on_status: Optional[Callable[[str], None]] = None,
        interface: str = "",
    ):
        self.flow_table = flow_table
        self.heuristics = heuristics
        self.alert_store = alert_store
        self.llm_analyzer = llm_analyzer
        self.on_alert = on_alert
        self.on_status = on_status
        self.interface = interface.strip() or None
        self.running = False
        self._thread: Optional[threading.Thread] = None
        self._cleaner: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.packet_count = 0

    def _handle(self, raw_pkt) -> None:
        pkt = extract_packet(raw_pkt, ts=time.time())
        if pkt is None:
            return
        self.packet_count += 1
        hcfg = self.heuristics.hcfg
        flow, ctx = self.flow_table.add_packet(
            pkt,
            port_window=float(hcfg.get("port_scan_window_sec", 10)),
            auth_window=float(hcfg.get("bruteforce_window_sec", 15)),
        )
        alert = self.heuristics.evaluate_packet(pkt, flow, ctx, mode="live")
        if alert is not None:
            self.alert_store.add(alert)
            if self.on_alert:
                self.on_alert(alert)
            if self.llm_analyzer.enqueue(alert):
                self.heuristics.stats["sent_to_llm"] += 1

    def _sniff_loop(self) -> None:
        try:
            sniff(
                iface=self.interface,
                prn=self._handle,
                stop_filter=lambda _: self._stop_event.is_set(),
                store=False,
            )
        except Exception as e:
            if self.on_status:
                self.on_status(f"Ошибка перехвата: {e} (проверь Npcap и права администратора)")
        finally:
            self.running = False
            if self.on_status:
                self.on_status("Live-перехват остановлен")

    def _clean_loop(self) -> None:
        while not self._stop_event.is_set():
            self.flow_table.cleanup_expired()
            self.alert_store.save_if_dirty()
            self._stop_event.wait(5.0)

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()
        self.running = True
        self.packet_count = 0
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._cleaner = threading.Thread(target=self._clean_loop, daemon=True)
        self._thread.start()
        self._cleaner.start()
        if self.on_status:
            name = self.interface or "по умолчанию"
            self.on_status(f"Live-перехват запущен ({name})")

    def stop(self) -> None:
        self.running = False
        self._stop_event.set()
        self.alert_store.save_if_dirty()


class PcapReplayer:
    """Воспроизведение PCAP-файла через потоковый PcapReader."""

    def __init__(
        self,
        pcap_path: str,
        flow_table: FlowTable,
        heuristics: HeuristicEngine,
        alert_store: AlertStore,
        llm_analyzer: LLMAnalyzer,
        on_alert: Optional[Callable[[Alert], None]] = None,
        on_status: Optional[Callable[[str], None]] = None,
        on_progress: Optional[Callable[[int, str], None]] = None,
        max_packets: int = 50000,
        delay_ms: float = 0.0,
    ):
        self.pcap_path = pcap_path
        self.flow_table = flow_table
        self.heuristics = heuristics
        self.alert_store = alert_store
        self.llm_analyzer = llm_analyzer
        self.on_alert = on_alert
        self.on_status = on_status
        self.on_progress = on_progress
        self.max_packets = max_packets
        self.delay_ms = delay_ms
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.running = False

    def _run(self) -> None:
        count = 0
        alerts_cnt = 0
        try:
            if self.on_status:
                self.on_status(f"Чтение PCAP: {self.pcap_path}")
            hcfg = self.heuristics.hcfg
            pw = float(hcfg.get("port_scan_window_sec", 10))
            aw = float(hcfg.get("bruteforce_window_sec", 15))

            with PcapReader(self.pcap_path) as reader:
                for raw_pkt in reader:
                    if self._stop_event.is_set() or (self.max_packets > 0 and count >= self.max_packets):
                        break
                    pkt = extract_packet(raw_pkt)
                    if pkt is None:
                        continue
                    count += 1
                    flow, ctx = self.flow_table.add_packet(pkt, port_window=pw, auth_window=aw)
                    alert = self.heuristics.evaluate_packet(pkt, flow, ctx, mode="pcap")
                    if alert is not None:
                        alerts_cnt += 1
                        self.alert_store.add(alert)
                        if self.on_alert:
                            self.on_alert(alert)
                        if self.llm_analyzer.enqueue(alert):
                            self.heuristics.stats["sent_to_llm"] += 1
                    if count % 500 == 0 and self.on_progress:
                        self.on_progress(count, f"PCAP: {count} пак., алертов: {alerts_cnt}")
                    if self.delay_ms > 0:
                        time.sleep(self.delay_ms / 1000.0)

            self.alert_store.save_now()
            if self.on_status:
                self.on_status(f"PCAP завершён: {count} пак., алертов: {alerts_cnt}")
        except Exception as e:
            if self.on_status:
                self.on_status(f"Ошибка PCAP: {e}")
        finally:
            self.running = False
            if self.on_progress:
                self.on_progress(count, f"Готово: {count} пак., алертов: {alerts_cnt}")

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()
        self.running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.running = False


class CsvReplayer:
    """Прогон CSE-CIC-IDS2018 CSV с онлайн-метриками TP/FP/TN/FN."""

    def __init__(
        self,
        csv_path: str,
        heuristics: HeuristicEngine,
        alert_store: AlertStore,
        llm_analyzer: LLMAnalyzer,
        on_alert: Optional[Callable[[Alert], None]] = None,
        on_status: Optional[Callable[[str], None]] = None,
        on_progress: Optional[Callable[[int, str], None]] = None,
        max_rows: int = 10000,
        delay_ms: float = 0.0,
    ):
        self.csv_path = csv_path
        self.heuristics = heuristics
        self.alert_store = alert_store
        self.llm_analyzer = llm_analyzer
        self.on_alert = on_alert
        self.on_status = on_status
        self.on_progress = on_progress
        self.max_rows = max_rows
        self.delay_ms = delay_ms
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.running = False
        self.metrics = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "processed": 0}

    def _run(self) -> None:
        processed = 0
        alerts_cnt = 0
        try:
            if self.on_status:
                self.on_status(f"Прогон CSV: {self.csv_path}")
            with open(self.csv_path, "r", encoding="utf-8", errors="replace") as f:
                reader = csv.DictReader(f)
                for idx, row in enumerate(reader, start=1):
                    if self._stop_event.is_set() or (self.max_rows > 0 and processed >= self.max_rows):
                        break
                    true_label = str(row.get("Label", "")).strip()
                    if true_label.lower() == "label":
                        continue

                    alert = self.heuristics.evaluate_csv_row(row, idx)
                    processed += 1
                    self.metrics["processed"] = processed

                    if true_label:
                        is_attack_true = (true_label.lower() != "benign")
                        is_attack_pred = (alert is not None)
                        if is_attack_true and is_attack_pred:
                            self.metrics["tp"] += 1
                        elif not is_attack_true and is_attack_pred:
                            self.metrics["fp"] += 1
                        elif not is_attack_true and not is_attack_pred:
                            self.metrics["tn"] += 1
                        else:
                            self.metrics["fn"] += 1

                    if alert is not None:
                        alerts_cnt += 1
                        self.alert_store.add(alert)
                        if self.on_alert:
                            self.on_alert(alert)
                        if self.llm_analyzer.enqueue(alert):
                            self.heuristics.stats["sent_to_llm"] += 1

                    if processed % 250 == 0 and self.on_progress:
                        self.on_progress(processed, f"CSV: {processed} строк, алертов: {alerts_cnt}")
                    if self.delay_ms > 0:
                        time.sleep(self.delay_ms / 1000.0)

            self.alert_store.save_now()
            tp, fp, tn, fn = self.metrics["tp"], self.metrics["fp"], self.metrics["tn"], self.metrics["fn"]
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
            summary = f"CSV завершён: {processed} строк | Алертов: {alerts_cnt} | P={prec:.2f} R={rec:.2f} F1={f1:.2f}"
            if self.on_status:
                self.on_status(summary)
        except Exception as e:
            if self.on_status:
                self.on_status(f"Ошибка CSV: {e}")
        finally:
            self.running = False
            if self.on_progress:
                self.on_progress(processed, f"Готово: {processed} строк, алертов: {alerts_cnt}")

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()
        self.running = True
        self.metrics = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "processed": 0}
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.running = False