import json
import re
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from queue import Empty, Full, Queue
from typing import Callable, Optional, Tuple

from common import Alert

SYSTEM_PROMPT = """Ты — аналитик SOC в системе обнаружения вторжений (IDS).
Событие уже прошло быстрые эвристики и содержит явные признаки аномалии.
Оцени его строго по техническим признакам (не считай событие безопасным без веской причины!):

Критерии:
1. "attack" — признаки соответствуют реальной атаке:
   - порт 21 (FTP) или 22 (SSH) с коротким потоком, RST/SYN или всплеском попыток → BruteForce;
   - порт 80/443/8080 с высоким PPS/BPS, затяжным медленным соединением (Slowloris), RST при большом пакете или отсутствием ответа сервера (Bwd=0) → DoS/DDoS;
   - порт 8080/4444/5555/6667/1337/31337/9001 или строгая периодичность IAT_std << IAT_mean → Bot/C2;
   - сигнатуры SQLi/XSS/LFI/CMD/Log4Shell, сканирование портов, SYN-флуд → attack.
2. "false_positive" — ставь ТОЛЬКО если поток явно похож на обычный легитимный трафик (например, порт 443 или 80, нормальный двусторонний обмен Fwd и Bwd, низкий PPS < 50, нет SQLi/XSS/сканирования/RST-аномалий).
3. "suspicious" — признаков недостаточно для уверенного выбора между атакой и нормой.

Примеры:
- DstPort=22, FlowDur=120ms, RST=1, rule=CSV-SSH-BF → verdict="attack", attack_type="SSH-Bruteforce"
- DstPort=8080, PPS=120, rule=CSV-BOT-PORT → verdict="attack", attack_type="Bot"
- DstPort=443, FlowDur=8500ms, Fwd=5pkts/1200B, Bwd=4pkts/1800B, PPS=1.1, RST=0 → verdict="false_positive", attack_type="Benign"

Отвечай СТРОГО одним JSON-объектом без markdown:
{
  "verdict": "attack" | "suspicious" | "false_positive",
  "attack_type": "название атаки или Benign",
  "severity": "high" | "medium" | "low" | "info",
  "confidence": 0.0-1.0,
  "explanation": "1-2 коротких предложения на русском с опорой на признаки",
  "recommendation": "1 конкретное действие для администратора на русском"
}"""


def _extract_json(raw_text: str) -> dict:
    text = (raw_text or "").strip()
    # Удаляем блоки <think>...</think> у reasoning-моделей (Qwen3/R1)
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE).strip()
    # Убираем возможную markdown-обёртку (hex \x60 = символ backtick)
    text = re.sub(r"^\x60\x60\x60(?:json)?\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\s*\x60\x60\x60$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if m:
            return json.loads(m.group(0))
        raise


def _normalize_result(parsed: dict, alert: Alert) -> dict:
    verdict = str(parsed.get("verdict", "suspicious")).lower().strip()
    if verdict not in ("attack", "suspicious", "false_positive"):
        verdict = "suspicious"

    severity = str(parsed.get("severity", alert.severity)).lower().strip()
    if severity not in ("high", "medium", "low", "info"):
        severity = alert.severity
    if verdict == "false_positive":
        severity = "info"

    try:
        conf = float(parsed.get("confidence", 0.5))
        conf = max(0.0, min(1.0, conf))
    except (TypeError, ValueError):
        conf = 0.5

    return {
        "llm_verdict": verdict,
        "llm_attack_type": str(parsed.get("attack_type", alert.attack_hint))[:80],
        "severity": severity,
        "llm_confidence": round(conf, 2),
        "llm_explanation": str(parsed.get("explanation", "")).strip()[:600],
        "llm_recommendation": str(parsed.get("recommendation", "")).strip()[:400],
    }


def _heuristic_fallback(alert: Alert, reason: str = "") -> dict:
    if alert.risk_score >= 60:
        verdict = "attack"
        conf = 0.72
        rec = "Проверить хост-источник и при подтверждении временно заблокировать IP/сессию."
    elif alert.risk_score >= 35:
        verdict = "suspicious"
        conf = 0.55
        rec = "Провести ручную проверку логов сервиса и повторных соединений от источника."
    else:
        verdict = "false_positive"
        conf = 0.60
        rec = "Оставить в журнале наблюдения; при повторении уточнить пороги эвристик."

    suffix = f" (LLM недоступна: {reason})" if reason else " (режим без LLM)"
    return {
        "llm_status": "fallback",
        "llm_verdict": verdict,
        "llm_attack_type": alert.attack_hint if verdict != "false_positive" else "Benign",
        "severity": "info" if verdict == "false_positive" else alert.severity,
        "llm_confidence": conf,
        "llm_explanation": f"Оценка выполнена по эвристическому риску {alert.risk_score}/100: {alert.details}{suffix}",
        "llm_recommendation": rec,
        "llm_latency_ms": 0.0,
    }


def _http_post_json(url: str, payload: dict, headers: Optional[dict] = None, timeout: float = 25.0) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
    return json.loads(body)


def _call_ollama(llm_cfg: dict, user_prompt: str) -> str:
    base = str(llm_cfg.get("ollama_url", "http://localhost:11434")).rstrip("/")
    url = f"{base}/api/chat"
    model = str(llm_cfg.get("ollama_model", "qwen2.5:3b")).strip()
    timeout = float(llm_cfg.get("timeout_sec", 25.0))
    disable_thinking = bool(llm_cfg.get("disable_thinking", True))

    payload = {
        "model": model,
        "stream": False,
        "format": "json",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "options": {
            "temperature": 0.05,
            "num_ctx": 2048,
            "num_predict": 200,
        },
    }
    if disable_thinking and any(tag in model.lower() for tag in ("qwen3", "r1", "deepseek-r1")):
        payload["think"] = False

    try:
        res = _http_post_json(url, payload, timeout=timeout)
    except urllib.error.HTTPError as e:
        if "think" in payload and e.code == 400:
            payload.pop("think", None)
            res = _http_post_json(url, payload, timeout=timeout)
        else:
            raise
    return res.get("message", {}).get("content", "")


def _call_openai_compat(llm_cfg: dict, user_prompt: str) -> str:
    url = str(llm_cfg.get("openai_url", "https://api.deepseek.com/v1/chat/completions")).strip()
    model = str(llm_cfg.get("openai_model", "deepseek-chat")).strip()
    api_key = str(llm_cfg.get("openai_api_key", "")).strip()
    timeout = float(llm_cfg.get("timeout_sec", 25.0))

    headers = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 350,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    try:
        res = _http_post_json(url, payload, headers=headers, timeout=timeout)
    except urllib.error.HTTPError as e:
        if e.code == 400:
            payload.pop("response_format", None)
            res = _http_post_json(url, payload, headers=headers, timeout=timeout)
        else:
            raise
    choices = res.get("choices", [])
    if not choices:
        raise RuntimeError("Пустой ответ от API")
    return choices[0].get("message", {}).get("content", "")


def test_connection(llm_cfg: dict) -> Tuple[bool, str]:
    provider = str(llm_cfg.get("provider", "ollama")).lower()
    if not llm_cfg.get("enabled", True) or provider == "disabled":
        return True, "LLM отключена (работа только на эвристиках)."

    prompt = (
        "Событие: test SQLi probe. Src=10.0.0.5 Dst=10.0.0.1:80. "
        "Правила: SIG-SQLI-01. Риск: 65/100. Верни JSON-вердикт."
    )
    t0 = time.perf_counter()
    try:
        if provider == "ollama":
            raw = _call_ollama(llm_cfg, prompt)
            model_name = llm_cfg.get("ollama_model", "")
        else:
            raw = _call_openai_compat(llm_cfg, prompt)
            model_name = llm_cfg.get("openai_model", "")
        parsed = _extract_json(raw)
        ms = (time.perf_counter() - t0) * 1000
        return True, f"ОК ({provider} / {model_name}) за {ms:.0f} мс. Вердикт: {parsed.get('verdict')}"
    except Exception as e:
        return False, f"Ошибка подключения к {provider}: {e}"


class LLMAnalyzer:
    """Фоновый воркер для триажа подозрительных алертов через LLM."""

    def __init__(self, config: dict, on_update: Optional[Callable[[str, dict], None]] = None):
        self._lock = threading.RLock()
        self.cfg = dict(config.get("llm", {}))
        self.send_threshold = int(config.get("heuristics", {}).get("send_to_llm_score", 30))
        self.on_update = on_update

        max_q = int(self.cfg.get("max_queue_size", 100))
        self._queue: Queue = Queue(maxsize=max_q)
        self._stop_event = threading.Event()
        self._worker: Optional[threading.Thread] = None
        self._cache: OrderedDict = OrderedDict()
        self._latency_samples = []

        self.stats = {
            "analyzed": 0,
            "cached": 0,
            "confirmed": 0,
            "suspicious": 0,
            "suppressed_fp": 0,
            "fallback": 0,
            "errors": 0,
            "avg_latency_ms": 0.0,
        }

    def update_config(self, config: dict) -> None:
        with self._lock:
            self.cfg = dict(config.get("llm", {}))
            self.send_threshold = int(config.get("heuristics", {}).get("send_to_llm_score", 30))
            self._cache.clear()

    def reset_stats(self) -> None:
        with self._lock:
            for k in self.stats:
                self.stats[k] = 0 if k != "avg_latency_ms" else 0.0
            self._latency_samples.clear()
            self._cache.clear()

    def queue_size(self) -> int:
        return self._queue.qsize()

    def start(self) -> None:
        if self._worker and self._worker.is_alive():
            return
        self._stop_event.clear()
        self._worker = threading.Thread(target=self._run_loop, daemon=True)
        self._worker.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._worker:
            self._worker.join(timeout=2.0)

    def _build_prompt(self, alert: Alert) -> str:
        return (
            f"Источник события: {alert.source_mode}\n"
            f"Src: {alert.src_ip}:{alert.src_port} -> Dst: {alert.dst_ip}:{alert.dst_port}\n"
            f"Сработавшие эвристики: {', '.join(alert.rule_ids)}\n"
            f"Предположение эвристики: {alert.attack_hint} (риск {alert.risk_score}/100)\n"
            f"Причины: {alert.details}\n"
            f"Признаки/контекст: {alert.features_summary}\n"
            f"Проанализируй событие и верни JSON."
        )

    def _record_outcome(self, result: dict, from_cache: bool = False) -> None:
        with self._lock:
            if from_cache:
                self.stats["cached"] += 1
            elif result.get("llm_status") == "fallback":
                self.stats["fallback"] += 1
            else:
                self.stats["analyzed"] += 1
                lat = float(result.get("llm_latency_ms", 0.0))
                if lat > 0:
                    self._latency_samples.append(lat)
                    if len(self._latency_samples) > 100:
                        self._latency_samples.pop(0)
                    self.stats["avg_latency_ms"] = round(
                        sum(self._latency_samples) / len(self._latency_samples), 1
                    )
            v = result.get("llm_verdict")
            if v == "attack":
                self.stats["confirmed"] += 1
            elif v == "false_positive":
                self.stats["suppressed_fp"] += 1
            else:
                self.stats["suspicious"] += 1

    def analyze_sync(self, alert: Alert, use_cache: bool = True) -> dict:
        with self._lock:
            cfg = dict(self.cfg)

        provider = str(cfg.get("provider", "ollama")).lower()
        if not cfg.get("enabled", True) or provider == "disabled":
            res = _heuristic_fallback(alert, "")
            res["llm_status"] = "disabled"
            return res

        cache_key = alert.cache_key
        ttl = float(cfg.get("cache_ttl_sec", 600))
        if use_cache and cache_key:
            with self._lock:
                entry = self._cache.get(cache_key)
                if entry and (time.time() - entry[0]) < ttl:
                    self._cache.move_to_end(cache_key)
                    cached_res = dict(entry[1])
                    cached_res["llm_status"] = "cached"
                    cached_res["llm_latency_ms"] = 0.0
                    self._record_outcome(cached_res, from_cache=True)
                    return cached_res

        prompt = self._build_prompt(alert)
        t0 = time.perf_counter()
        try:
            if provider == "ollama":
                raw = _call_ollama(cfg, prompt)
            else:
                raw = _call_openai_compat(cfg, prompt)
            parsed = _extract_json(raw)
            norm = _normalize_result(parsed, alert)
            norm["llm_status"] = "done"
            norm["llm_latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)

            if cache_key:
                with self._lock:
                    self._cache[cache_key] = (time.time(), dict(norm))
                    max_c = int(cfg.get("cache_size", 256))
                    while len(self._cache) > max_c:
                        self._cache.popitem(last=False)

            self._record_outcome(norm, from_cache=False)
            return norm
        except Exception as e:
            with self._lock:
                self.stats["errors"] += 1
            res = _heuristic_fallback(alert, str(e)[:80])
            self._record_outcome(res, from_cache=False)
            return res

    def enqueue(self, alert: Alert, force: bool = False) -> bool:
        with self._lock:
            enabled = bool(self.cfg.get("enabled", True))
            provider = str(self.cfg.get("provider", "ollama")).lower()
            thr = self.send_threshold

        if not enabled or provider == "disabled":
            res = _heuristic_fallback(alert, "")
            res["llm_status"] = "disabled"
            if self.on_update:
                self.on_update(alert.id, res)
            return False

        if not force and alert.risk_score < thr:
            res = _heuristic_fallback(alert, "ниже порога эскалации")
            res["llm_status"] = "disabled"
            if self.on_update:
                self.on_update(alert.id, res)
            return False

        try:
            self._queue.put_nowait((alert, not force))
            return True
        except Full:
            res = _heuristic_fallback(alert, "очередь LLM заполнена")
            if self.on_update:
                self.on_update(alert.id, res)
            return False

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                alert, use_cache = self._queue.get(timeout=0.3)
            except Empty:
                continue
            try:
                result = self.analyze_sync(alert, use_cache=use_cache)
                if self.on_update:
                    self.on_update(alert.id, result)
            finally:
                self._queue.task_done()