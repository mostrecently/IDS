import datetime
import os
import queue
import threading
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional

import customtkinter as ctk

from common import (
    Alert,
    AlertStore,
    FlowTable,
    load_config,
    load_rules,
    proto_name,
    save_config,
    save_rules,
)
from heuristics import HeuristicEngine
from ids_core import CsvReplayer, PacketSniffer, PcapReplayer, list_interfaces
from llm_analyzer import LLMAnalyzer, test_connection

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


class HybridIDSApp(ctk.CTk):
    def __init__(self, config_path: str = "config.json"):
        super().__init__()
        self.title("IDS 2.0 — Гибридная система (Эвристики + LLM)")
        self.geometry("1360x820")
        self.minsize(1100, 680)

        self.config_path = config_path
        self.cfg = load_config(config_path)
        self.rules_path = self.cfg.get("app", {}).get("rules_file", "rules.json")
        self.rules = load_rules(self.rules_path)

        self.ui_queue: queue.Queue = queue.Queue()
        self.alert_store = AlertStore(
            path=self.cfg.get("app", {}).get("alerts_file", "alerts.json"),
            max_items=int(self.cfg.get("app", {}).get("max_alerts_in_memory", 2000)),
        )
        self.flow_table = FlowTable(
            timeout_sec=float(self.cfg.get("heuristics", {}).get("flow_timeout_sec", 60))
        )
        self.heuristics = HeuristicEngine(self.rules, self.cfg)
        self.llm = LLMAnalyzer(self.cfg, on_update=self._on_llm_update_bg)
        self.llm.start()

        self.active_runner = None
        self.interfaces: List = list_interfaces()
        self.iface_map: Dict[str, str] = {label: val for label, val in self.interfaces}
        self.selected_file_path = ""
        self.rule_vars: List[tuple] = []
        self._selected_alert_id: Optional[str] = None

        self._build_layout()
        self._poll_ui_queue()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------ Потокобезопасные коллбэки ------------------

    def _on_alert_bg(self, alert: Alert) -> None:
        self.ui_queue.put(("new_alert", alert))

    def _on_llm_update_bg(self, alert_id: str, fields: dict) -> None:
        self.alert_store.update_alert(alert_id, fields)
        self.ui_queue.put(("llm_update", alert_id))

    def _on_status_bg(self, msg: str) -> None:
        self.ui_queue.put(("status", msg))

    def _on_progress_bg(self, _count: int, msg: str) -> None:
        self.ui_queue.put(("progress", msg))

    # ------------------ Построение GUI ------------------

    def _build_layout(self) -> None:
        header = ctk.CTkFrame(self, height=58, corner_radius=0)
        header.pack(fill="x", padx=0, pady=0)

        logo_loaded = False
        if os.path.exists("shield.png"):
            try:
                from PIL import Image
                img = ctk.CTkImage(Image.open("shield.png"), size=(34, 34))
                ctk.CTkLabel(header, image=img, text="").pack(side="left", padx=(16, 6), pady=10)
                logo_loaded = True
            except Exception:
                pass
        prefix = "" if logo_loaded else "🛡 "
        ctk.CTkLabel(
            header,
            text=f"{prefix}IDS 2.0  |  Эвристические правила + LLM",
            font=ctk.CTkFont(size=18, weight="bold"),
        ).pack(side="left", padx=(4 if logo_loaded else 16, 12), pady=12)

        self.status_label = ctk.CTkLabel(header, text="Готово к запуску", text_color="#8ab4f8")
        self.status_label.pack(side="right", padx=18)

        self.tabs = ctk.CTkTabview(self)
        self.tabs.pack(fill="both", expand=True, padx=12, pady=(8, 12))

        self.tab_monitor = self.tabs.add("Мониторинг")
        self.tab_rules = self.tabs.add("Правила")
        self.tab_llm = self.tabs.add("Настройки LLM")
        self.tab_stats = self.tabs.add("Статистика и экспорт")

        self._build_monitor_tab()
        self._build_rules_tab()
        self._build_llm_tab()
        self._build_stats_tab()

    def _build_monitor_tab(self) -> None:
        ctrl = ctk.CTkFrame(self.tab_monitor)
        ctrl.pack(fill="x", padx=6, pady=(4, 8))

        ctk.CTkLabel(ctrl, text="Режим:").pack(side="left", padx=(10, 4), pady=8)
        self.mode_var = ctk.StringVar(value="CSV")
        self.mode_menu = ctk.CTkOptionMenu(
            ctrl, values=["Live", "PCAP", "CSV"], variable=self.mode_var, width=90, command=self._on_mode_change
        )
        self.mode_menu.pack(side="left", padx=4)

        self.iface_var = ctk.StringVar(value=self.interfaces[0][0])
        self.iface_menu = ctk.CTkOptionMenu(
            ctrl, values=[label for label, _ in self.interfaces], variable=self.iface_var, width=250
        )

        self.file_btn = ctk.CTkButton(ctrl, text="Выбрать файл...", width=130, command=self._choose_file)
        self.file_label = ctk.CTkLabel(ctrl, text="файл не выбран", text_color="gray", width=210, anchor="w")

        ctk.CTkLabel(ctrl, text="Лимит:").pack(side="left", padx=(12, 4))
        self.limit_entry = ctk.CTkEntry(ctrl, width=75)
        self.limit_entry.insert(0, "5000")
        self.limit_entry.pack(side="left", padx=2)

        self.clear_btn = ctk.CTkButton(ctrl, text="Очистить", width=90, fg_color="#4a5568", command=self._clear_alerts)
        self.clear_btn.pack(side="right", padx=(4, 10), pady=8)

        self.stop_btn = ctk.CTkButton(
            ctrl, text="Стоп", width=85, fg_color="#c0392b", state="disabled", command=self._stop_run
        )
        self.stop_btn.pack(side="right", padx=4)

        self.start_btn = ctk.CTkButton(ctrl, text="▶ Старт", width=100, fg_color="#27ae60", command=self._start_run)
        self.start_btn.pack(side="right", padx=4)

        self._on_mode_change(self.mode_var.get())

        cards = ctk.CTkFrame(self.tab_monitor, fg_color="transparent")
        cards.pack(fill="x", padx=6, pady=(0, 8))
        self.card_vars: Dict[str, ctk.StringVar] = {}
        card_defs = [
            ("events", "Событий всего", "#90caf9"),
            ("alerts", "Алертов (эвристика)", "#ffb74d"),
            ("llm_attack", "Подтв. LLM", "#ef5350"),
            ("llm_fp", "Подавлено FP (LLM)", "#66bb6a"),
            ("queue", "Очередь LLM", "#ce93d8"),
            ("latency", "Ср. время LLM", "#80deea"),
        ]
        for key, title, color in card_defs:
            f = ctk.CTkFrame(cards)
            f.pack(side="left", fill="x", expand=True, padx=4)
            v = ctk.StringVar(value="0")
            self.card_vars[key] = v
            ctk.CTkLabel(f, textvariable=v, font=ctk.CTkFont(size=22, weight="bold"), text_color=color).pack(
                pady=(6, 0)
            )
            ctk.CTkLabel(f, text=title, font=ctk.CTkFont(size=11), text_color="#b0bec5").pack(pady=(0, 6))

        body = ctk.CTkFrame(self.tab_monitor, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=6, pady=2)

        table_frame = ctk.CTkFrame(body)
        table_frame.pack(side="left", fill="both", expand=True, padx=(0, 6))

        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "IDS.Treeview",
            background="#1e222a",
            foreground="#e6edf3",
            fieldbackground="#1e222a",
            rowheight=25,
            font=("Segoe UI", 10),
        )
        style.configure(
            "IDS.Treeview.Heading", background="#2b313c", foreground="#ffffff", font=("Segoe UI", 10, "bold")
        )

        cols = ("time", "src", "dst", "rule", "score", "sev", "llm", "true")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings", style="IDS.Treeview")
        headers = {
            "time": ("Время", 72),
            "src": ("Источник", 120),
            "dst": ("Цель", 120),
            "rule": ("Эвристика", 190),
            "score": ("Риск", 50),
            "sev": ("Крит.", 65),
            "llm": ("Вердикт LLM", 125),
            "true": ("Метка CSV", 105),
        }
        for col, (text, w) in headers.items():
            self.tree.heading(col, text=text)
            self.tree.column(col, width=w, anchor="w")

        self.tree.tag_configure("high", foreground="#ff7b72")
        self.tree.tag_configure("medium", foreground="#f2cc60")
        self.tree.tag_configure("low", foreground="#79c0ff")
        self.tree.tag_configure("info", foreground="#7ee787")

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=(4, 0), pady=4)
        vsb.pack(side="right", fill="y", pady=4, padx=(0, 4))
        self.tree.bind("<<TreeviewSelect>>", self._on_select_alert)

        detail = ctk.CTkFrame(body, width=365)
        detail.pack(side="right", fill="y")
        detail.pack_propagate(False)

        ctk.CTkLabel(detail, text="Разбор события (Эвристика + LLM)", font=ctk.CTkFont(size=14, weight="bold")).pack(
            anchor="w", padx=12, pady=(10, 6)
        )
        self.detail_box = ctk.CTkTextbox(detail, wrap="word", font=ctk.CTkFont(size=12))
        self.detail_box.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.detail_box.insert(
            "1.0", "Выбери строку в таблице, чтобы увидеть причины срабатывания, вердикт LLM и рекомендации."
        )
        self.detail_box.configure(state="disabled")

        self.recheck_btn = ctk.CTkButton(detail, text="🔄 Перепроверить в LLM", command=self._recheck_selected)
        self.recheck_btn.pack(fill="x", padx=10, pady=(0, 10))

    def _build_rules_tab(self) -> None:
        top = ctk.CTkFrame(self.tab_rules)
        top.pack(fill="x", padx=6, pady=6)
        ctk.CTkLabel(
            top,
            text="Эвристические правила (rules.json) — можно включать/выключать и сохранять на лету",
            font=ctk.CTkFont(size=13, weight="bold"),
        ).pack(side="left", padx=12, pady=10)
        ctk.CTkButton(top, text="💾 Сохранить и применить", command=self._save_rules_ui).pack(
            side="right", padx=12, pady=8
        )

        scroll = ctk.CTkScrollableFrame(self.tab_rules)
        scroll.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.rule_vars = []

        for r in self.rules:
            row = ctk.CTkFrame(scroll)
            row.pack(fill="x", padx=4, pady=3)
            var = ctk.BooleanVar(value=bool(r.get("enabled", True)))
            self.rule_vars.append((r, var))
            ctk.CTkCheckBox(row, text=f"{r.get('id')}  |  {r.get('name')}", variable=var, width=420).pack(
                side="left", padx=10, pady=6
            )
            ctk.CTkLabel(
                row,
                text=f"Скор: {r.get('score')}  |  Крит: {r.get('severity')}  |  Класс: {r.get('attack_hint')}",
                text_color="#90a4ae",
            ).pack(side="right", padx=12)

    def _build_llm_tab(self) -> None:
        box = ctk.CTkFrame(self.tab_llm)
        box.pack(fill="both", expand=True, padx=20, pady=14)
        lcfg = self.cfg.get("llm", {})
        hcfg = self.cfg.get("heuristics", {})

        self.llm_enabled_var = ctk.BooleanVar(value=bool(lcfg.get("enabled", True)))
        ctk.CTkCheckBox(box, text="Включить второй слой (LLM-анализатор)", variable=self.llm_enabled_var).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=16, pady=(14, 10)
        )

        ctk.CTkLabel(box, text="Провайдер:").grid(row=1, column=0, sticky="w", padx=16, pady=6)
        self.llm_provider_var = ctk.StringVar(value=str(lcfg.get("provider", "ollama")))
        ctk.CTkOptionMenu(
            box, values=["ollama", "openai_compat", "disabled"], variable=self.llm_provider_var, width=240
        ).grid(row=1, column=1, sticky="w", padx=10, pady=6)

        ctk.CTkLabel(box, text="Ollama URL:").grid(row=2, column=0, sticky="w", padx=16, pady=6)
        self.ollama_url_e = ctk.CTkEntry(box, width=360)
        self.ollama_url_e.insert(0, str(lcfg.get("ollama_url", "http://localhost:11434")))
        self.ollama_url_e.grid(row=2, column=1, sticky="w", padx=10, pady=6)

        ctk.CTkLabel(box, text="Ollama модель:").grid(row=3, column=0, sticky="w", padx=16, pady=6)
        self.ollama_model_var = ctk.StringVar(value=str(lcfg.get("ollama_model", "qwen2.5:3b")))
        ctk.CTkComboBox(
            box,
            values=["qwen2.5:3b", "qwen2.5:7b", "qwen3:4b", "qwen3:8b", "qwen3.5:2b", "qwen3.5:4b"],
            variable=self.ollama_model_var,
            width=360,
        ).grid(row=3, column=1, sticky="w", padx=10, pady=6)

        self.disable_think_var = ctk.BooleanVar(value=bool(lcfg.get("disable_thinking", True)))
        ctk.CTkCheckBox(
            box, text="Отключать thinking-режим (быстрее для Qwen3 / Qwen3.5)", variable=self.disable_think_var
        ).grid(row=4, column=1, sticky="w", padx=10, pady=4)

        ctk.CTkLabel(box, text="DeepSeek / OpenAI URL:").grid(row=5, column=0, sticky="w", padx=16, pady=6)
        self.oai_url_e = ctk.CTkEntry(box, width=360)
        self.oai_url_e.insert(0, str(lcfg.get("openai_url", "https://api.deepseek.com/v1/chat/completions")))
        self.oai_url_e.grid(row=5, column=1, sticky="w", padx=10, pady=6)

        ctk.CTkLabel(box, text="Cloud модель:").grid(row=6, column=0, sticky="w", padx=16, pady=6)
        self.oai_model_e = ctk.CTkEntry(box, width=360)
        self.oai_model_e.insert(0, str(lcfg.get("openai_model", "deepseek-chat")))
        self.oai_model_e.grid(row=6, column=1, sticky="w", padx=10, pady=6)

        ctk.CTkLabel(box, text="API-ключ (DeepSeek и др.):").grid(row=7, column=0, sticky="w", padx=16, pady=6)
        self.oai_key_e = ctk.CTkEntry(box, width=360, show="*")
        self.oai_key_e.insert(0, str(lcfg.get("openai_api_key", "")))
        self.oai_key_e.grid(row=7, column=1, sticky="w", padx=10, pady=6)

        ctk.CTkLabel(box, text="Порог отправки в LLM (0–100):").grid(row=8, column=0, sticky="w", padx=16, pady=6)
        self.send_thr_e = ctk.CTkEntry(box, width=120)
        self.send_thr_e.insert(0, str(hcfg.get("send_to_llm_score", 30)))
        self.send_thr_e.grid(row=8, column=1, sticky="w", padx=10, pady=6)

        btns = ctk.CTkFrame(box, fg_color="transparent")
        btns.grid(row=9, column=0, columnspan=2, sticky="w", padx=16, pady=18)
        ctk.CTkButton(btns, text="💾 Сохранить настройки", command=self._save_llm_settings).pack(
            side="left", padx=(0, 10)
        )
        ctk.CTkButton(btns, text="🔌 Проверить соединение", fg_color="#2980b9", command=self._test_llm_ui).pack(
            side="left"
        )

        self.llm_test_label = ctk.CTkLabel(box, text="", text_color="#80deea", wraplength=700, justify="left")
        self.llm_test_label.grid(row=10, column=0, columnspan=2, sticky="w", padx=16, pady=4)

    def _build_stats_tab(self) -> None:
        top = ctk.CTkFrame(self.tab_stats)
        top.pack(fill="x", padx=12, pady=10)
        ctk.CTkButton(top, text="🔄 Обновить сводку", command=self._refresh_stats_text).pack(
            side="left", padx=10, pady=10
        )
        ctk.CTkButton(top, text="📤 Экспорт алертов в CSV", fg_color="#27ae60", command=self._export_csv).pack(
            side="left", padx=6
        )
        ctk.CTkButton(top, text="📤 Экспорт алертов в JSON", fg_color="#2980b9", command=self._export_json).pack(
            side="left", padx=6
        )

        self.stats_box = ctk.CTkTextbox(self.tab_stats, font=ctk.CTkFont(family="Consolas", size=13))
        self.stats_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self._refresh_stats_text()

    # ------------------ Обработчики UI ------------------

    def _on_mode_change(self, mode: str) -> None:
        self.iface_menu.pack_forget()
        self.file_btn.pack_forget()
        self.file_label.pack_forget()
        if mode == "Live":
            self.iface_menu.pack(side="left", padx=6, after=self.mode_menu)
        else:
            self.file_btn.pack(side="left", padx=6, after=self.mode_menu)
            self.file_label.pack(side="left", padx=4, after=self.file_btn)

    def _choose_file(self) -> None:
        mode = self.mode_var.get()
        if mode == "PCAP":
            ftypes = [("PCAP files", "*.pcap *.pcapng"), ("All files", "*.*")]
        else:
            ftypes = [("CSV files", "*.csv"), ("All files", "*.*")]
        init_dir = "dataset" if os.path.isdir("dataset") else "."
        path = filedialog.askopenfilename(initialdir=init_dir, filetypes=ftypes)
        if path:
            self.selected_file_path = path
            self.file_label.configure(text=os.path.basename(path), text_color="#e6edf3")

    def _start_run(self) -> None:
        mode = self.mode_var.get()
        try:
            limit = max(0, int(self.limit_entry.get().strip() or "0"))
        except ValueError:
            limit = 5000

        self.flow_table.reset()
        self.heuristics.reset_stats()
        self.llm.reset_stats()

        if mode == "Live":
            iface_val = self.iface_map.get(self.iface_var.get(), "")
            self.active_runner = PacketSniffer(
                flow_table=self.flow_table,
                heuristics=self.heuristics,
                alert_store=self.alert_store,
                llm_analyzer=self.llm,
                on_alert=self._on_alert_bg,
                on_status=self._on_status_bg,
                interface=iface_val,
            )
        elif mode == "PCAP":
            if not self.selected_file_path or not os.path.exists(self.selected_file_path):
                messagebox.showwarning("Файл не выбран", "Выбери PCAP-файл (например, из папки dataset/).")
                return
            self.active_runner = PcapReplayer(
                pcap_path=self.selected_file_path,
                flow_table=self.flow_table,
                heuristics=self.heuristics,
                alert_store=self.alert_store,
                llm_analyzer=self.llm,
                on_alert=self._on_alert_bg,
                on_status=self._on_status_bg,
                on_progress=self._on_progress_bg,
                max_packets=limit,
            )
        else:
            if not self.selected_file_path or not os.path.exists(self.selected_file_path):
                messagebox.showwarning("Файл не выбран", "Выбери CSV-файл из CIC-IDS2018 (например, 02-14-2018.csv).")
                return
            self.active_runner = CsvReplayer(
                csv_path=self.selected_file_path,
                heuristics=self.heuristics,
                alert_store=self.alert_store,
                llm_analyzer=self.llm,
                on_alert=self._on_alert_bg,
                on_status=self._on_status_bg,
                on_progress=self._on_progress_bg,
                max_rows=limit,
            )

        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.active_runner.start()

    def _stop_run(self) -> None:
        if self.active_runner:
            self.active_runner.stop()
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.status_label.configure(text="Остановлено")

    def _clear_alerts(self) -> None:
        self.alert_store.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._selected_alert_id = None
        self.heuristics.reset_stats()
        self.llm.reset_stats()
        self._update_cards()
        self._refresh_stats_text()

    def _format_alert_row(self, a: Alert) -> tuple:
        ts_str = datetime.datetime.fromtimestamp(a.timestamp).strftime("%H:%M:%S")
        src = f"{a.src_ip}:{a.src_port}" if a.src_port else a.src_ip
        dst = f"{a.dst_ip}:{a.dst_port}" if a.dst_port else a.dst_ip
        llm_txt = {
            "pending": "⏳ анализ...",
            "done": a.llm_verdict,
            "cached": f"{a.llm_verdict} (кэш)",
            "fallback": f"{a.llm_verdict} (fallback)",
            "disabled": "без LLM",
            "error": "ошибка",
        }.get(a.llm_status, a.llm_status)
        return (
            ts_str,
            src,
            dst,
            a.rule_name,
            str(a.risk_score),
            a.effective_severity().upper(),
            llm_txt,
            a.true_label or "—",
        )

    def _on_select_alert(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        aid = sel[0]
        self._selected_alert_id = aid
        a = self.alert_store.get(aid)
        if not a:
            return
        text = (
            f"ID: {a.id}  |  Режим: {a.source_mode.upper()}\n"
            f"Маршрут: {a.src_ip}:{a.src_port} -> {a.dst_ip}:{a.dst_port} ({proto_name(a.protocol)})\n"
            f"Правила: {', '.join(a.rule_ids)}\n"
            f"Риск (эвристика): {a.risk_score}/100  |  Класс: {a.attack_hint}\n"
            f"Истинная метка (CSV): {a.true_label or 'неизвестно'}\n"
            f"\n--- Причины эвристики ---\n{a.details}\n"
            f"\n--- Контекст потока ---\n{a.features_summary}\n"
            f"\n--- Вердикт LLM ({a.llm_status}) ---\n"
            f"Решение: {a.llm_verdict or 'ожидает'}  |  Тип: {a.llm_attack_type or '—'}\n"
            f"Уверенность: {a.llm_confidence:.2f}  |  Время: {a.llm_latency_ms:.0f} мс\n"
            f"\nОбъяснение:\n{a.llm_explanation or '—'}\n"
            f"\nРекомендация:\n{a.llm_recommendation or '—'}\n"
        )
        self.detail_box.configure(state="normal")
        self.detail_box.delete("1.0", "end")
        self.detail_box.insert("1.0", text)
        self.detail_box.configure(state="disabled")

    def _recheck_selected(self) -> None:
        if not self._selected_alert_id:
            return
        a = self.alert_store.get(self._selected_alert_id)
        if not a:
            return
        self.alert_store.update_alert(a.id, {"llm_status": "pending"})
        self.tree.item(a.id, values=self._format_alert_row(a), tags=(a.effective_severity(),))
        self.llm.enqueue(a, force=True)

    def _save_rules_ui(self) -> None:
        for r, var in self.rule_vars:
            r["enabled"] = bool(var.get())
        save_rules(self.rules, self.rules_path)
        self.heuristics.reload(self.rules, self.cfg)
        messagebox.showinfo("Сохранено", "Правила обновлены и применены.")

    def _collect_llm_cfg(self) -> dict:
        try:
            send_thr = max(0, min(100, int(self.send_thr_e.get().strip() or "30")))
        except ValueError:
            send_thr = 30
        self.cfg["heuristics"]["send_to_llm_score"] = send_thr
        self.cfg["llm"]["enabled"] = bool(self.llm_enabled_var.get())
        self.cfg["llm"]["provider"] = self.llm_provider_var.get()
        self.cfg["llm"]["ollama_url"] = self.ollama_url_e.get().strip()
        self.cfg["llm"]["ollama_model"] = self.ollama_model_var.get().strip()
        self.cfg["llm"]["disable_thinking"] = bool(self.disable_think_var.get())
        self.cfg["llm"]["openai_url"] = self.oai_url_e.get().strip()
        self.cfg["llm"]["openai_model"] = self.oai_model_e.get().strip()
        self.cfg["llm"]["openai_api_key"] = self.oai_key_e.get().strip()
        return self.cfg

    def _save_llm_settings(self) -> None:
        self._collect_llm_cfg()
        save_config(self.cfg, self.config_path)
        self.heuristics.reload(self.rules, self.cfg)
        self.llm.update_config(self.cfg)
        messagebox.showinfo("Сохранено", "Настройки LLM сохранены в config.json и применены.")

    def _test_llm_ui(self) -> None:
        self._collect_llm_cfg()
        self.llm_test_label.configure(text="Проверяю соединение...", text_color="#f2cc60")
        cfg_copy = dict(self.cfg["llm"])

        def worker():
            ok, msg = test_connection(cfg_copy)
            self.ui_queue.put(("llm_test", (ok, msg)))

        threading.Thread(target=worker, daemon=True).start()

    def _export_csv(self) -> None:
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if path:
            n = self.alert_store.export_csv(path)
            messagebox.showinfo("Экспорт", f"Сохранено {n} алертов в {path}")

    def _export_json(self) -> None:
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if path:
            n = self.alert_store.export_json(path)
            messagebox.showinfo("Экспорт", f"Сохранено {n} алертов в {path}")

    def _update_cards(self) -> None:
        hs = self.heuristics.stats
        ls = self.llm.stats
        self.card_vars["events"].set(str(hs["events_total"]))
        self.card_vars["alerts"].set(str(hs["flagged"]))
        self.card_vars["llm_attack"].set(str(ls["confirmed"]))
        self.card_vars["llm_fp"].set(str(ls["suppressed_fp"]))
        self.card_vars["queue"].set(str(self.llm.queue_size()))
        self.card_vars["latency"].set(f"{ls['avg_latency_ms']:.0f} мс")

    def _refresh_stats_text(self) -> None:
        alerts = self.alert_store.get_all()
        hs = self.heuristics.stats
        ls = self.llm.stats

        by_type: Dict[str, int] = {}
        by_sev: Dict[str, int] = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for a in alerts:
            by_type[a.attack_hint] = by_type.get(a.attack_hint, 0) + 1
            s = a.effective_severity()
            by_sev[s] = by_sev.get(s, 0) + 1

        pct_filtered = (hs["passed_clean"] / hs["events_total"] * 100.0) if hs["events_total"] else 0.0
        lines = [
            "=== СВОДКА ГИБРИДНОЙ IDS 2.0 ===",
            f"Всего обработано событий: {hs['events_total']}",
            f"Отсеяно быстрыми эвристиками (clean): {hs['passed_clean']} ({pct_filtered:.1f}%)",
            f"Помечено эвристиками (алертов): {hs['flagged']}",
            f"Подавлено дубликатов: {hs['dedup_skipped']}",
            f"Отправлено в LLM-слой: {hs['sent_to_llm']}",
            "",
            "--- Статистика LLM ---",
            f"Проанализировано напрямую: {ls['analyzed']}  |  Из кэша: {ls['cached']}",
            f"Подтверждено атак: {ls['confirmed']}  |  Подозрительных: {ls['suspicious']}  |  Подавлено FP: {ls['suppressed_fp']}",
            f"Fallback: {ls['fallback']}  |  Ошибок: {ls['errors']}  |  Среднее время: {ls['avg_latency_ms']:.1f} мс",
            "",
            "--- Распределение по критичности (после LLM) ---",
            f"HIGH: {by_sev['high']}  |  MEDIUM: {by_sev['medium']}  |  LOW: {by_sev['low']}  |  INFO (FP): {by_sev['info']}",
            "",
            "--- Топ типов атак ---",
        ]
        for k, v in sorted(by_type.items(), key=lambda x: x[1], reverse=True):
            lines.append(f"  {k}: {v}")

        if isinstance(self.active_runner, CsvReplayer):
            m = self.active_runner.metrics
            tp, fp, tn, fn = m["tp"], m["fp"], m["tn"], m["fn"]
            if (tp + fp + tn + fn) > 0:
                prec = tp / (tp + fp) if (tp + fp) else 0.0
                rec = tp / (tp + fn) if (tp + fn) else 0.0
                f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
                lines += [
                    "",
                    "--- Метрики первого слоя на CSV ---",
                    f"TP={tp}  FP={fp}  TN={tn}  FN={fn}",
                    f"Precision={prec:.3f}  Recall={rec:.3f}  F1={f1:.3f}",
                ]

        self.stats_box.configure(state="normal")
        self.stats_box.delete("1.0", "end")
        self.stats_box.insert("1.0", "\n".join(lines))
        self.stats_box.configure(state="disabled")

    def _poll_ui_queue(self) -> None:
        try:
            for _ in range(100):
                kind, payload = self.ui_queue.get_nowait()
                if kind == "new_alert":
                    a: Alert = payload
                    self.tree.insert("", 0, iid=a.id, values=self._format_alert_row(a), tags=(a.effective_severity(),))
                    children = self.tree.get_children()
                    if len(children) > 1500:
                        self.tree.delete(children[-1])
                elif kind == "llm_update":
                    aid = payload
                    a = self.alert_store.get(aid)
                    if a and self.tree.exists(aid):
                        self.tree.item(aid, values=self._format_alert_row(a), tags=(a.effective_severity(),))
                    if aid == self._selected_alert_id:
                        self._on_select_alert()
                elif kind == "status":
                    self.status_label.configure(text=str(payload))
                    if any(w in str(payload) for w in ("завершён", "остановлен", "Ошибка")):
                        self.start_btn.configure(state="normal")
                        self.stop_btn.configure(state="disabled")
                elif kind == "progress":
                    self.status_label.configure(text=str(payload))
                elif kind == "llm_test":
                    ok, msg = payload
                    self.llm_test_label.configure(text=msg, text_color="#7ee787" if ok else "#ff7b72")
        except queue.Empty:
            pass

        self._update_cards()
        self.after(200, self._poll_ui_queue)

    def _on_close(self) -> None:
        try:
            if self.active_runner:
                self.active_runner.stop()
            self.llm.stop()
            self.alert_store.save_now()
        finally:
            self.destroy()