# IDS 2.0 — Гибридная система обнаружения вторжений (Эвристики + LLM)

Десктопное приложение (customtkinter), объединяющее быстрый слой сигнатурных и поведенческих эвристик со вторым слоем контекстного анализа и объяснения событий на базе локальной LLM (Ollama / Qwen 2.5 3B).

## Возможности
- 3 режима анализа: Live (Scapy + Npcap), PCAP-файлы, CSV (CSE-CIC-IDS2018)
- 12 настраиваемых сигнатурных правил (rules.json) + поведенческие эвристики
- Локальная LLM через Ollama (qwen2.5:3b) с кэшированием и fallback-режимом
- Опциональный облачный резерв (DeepSeek / OpenAI-совместимый API)
- Скрипт бенчмарка eval_benchmark.py (сравнение с XGBoost v1.0 + графики)

## Результаты (CSE-CIC-IDS2018, 2000 потоков)
- XGBoost (v1.0): Precision 0.9637 | Recall 0.9929 | F1 0.9781 | FPR 19.87%
- Heuristics (Слой 1): Precision 0.9946 | Recall 0.7641 | F1 0.8642 | FPR 2.21%
- Hybrid + LLM (qwen2.5:3b): Precision 0.9955 | Recall 0.6578 | F1 0.7921 | FPR 1.58%

## Запуск (Windows)
1. python -m venv .venv
2. .venv\Scripts\activate
3. pip install -r requirements.txt
4. ollama pull qwen2.5:3b
5. python main.py