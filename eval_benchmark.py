import argparse
import csv
import json
import os
import time
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from common import load_config, load_rules
from heuristics import HeuristicEngine
from llm_analyzer import LLMAnalyzer


def calc_metrics(y_true, y_pred):
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    acc = (tp + tn) / max(tp + fp + tn + fn, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    fpr = fp / max(fp + tn, 1)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def eval_legacy_xgboost(df: pd.DataFrame, y_true_bin):
    model_path = os.path.join("legacy_ml", "xgboost_model.pkl")
    enc_path = os.path.join("legacy_ml", "label_encoder.pkl")
    feat_path = os.path.join("legacy_ml", "feature_columns.pkl")
    if not (os.path.exists(model_path) and os.path.exists(enc_path) and os.path.exists(feat_path)):
        print("[XGBoost] Файлы в legacy_ml/ не найдены — пропускаю baseline.")
        return None

    import joblib
    model = joblib.load(model_path)
    le = joblib.load(enc_path)
    feature_cols = joblib.load(feat_path)

    work = df.copy()
    for col in ["Timestamp", "Flow ID", "Src IP", "Dst IP", "Label"]:
        if col in work.columns:
            work = work.drop(columns=[col])
    for col in work.columns:
        work[col] = pd.to_numeric(work[col], errors="coerce")
    work = work.fillna(0).replace([np.inf, -np.inf], 0)
    for col in feature_cols:
        if col not in work.columns:
            work[col] = 0.0
    X = work[feature_cols].astype("float32").values

    t0 = time.perf_counter()
    preds = model.predict(X)
    dt_ms = (time.perf_counter() - t0) * 1000
    pred_labels = le.inverse_transform(preds)
    y_pred_bin = [0 if str(lbl).strip().lower() == "benign" else 1 for lbl in pred_labels]

    m = calc_metrics(y_true_bin, y_pred_bin)
    m["model"] = "XGBoost (v1.0)"
    m["avg_latency_ms"] = round(dt_ms / max(len(X), 1), 4)
    m["total_time_s"] = round(dt_ms / 1000.0, 2)
    return m


def plot_charts(results, funnel, out_dir):
    # 1. Сравнение метрик
    labels = [r["model"] for r in results]
    metrics = ["precision", "recall", "f1", "fpr"]
    titles = ["Precision", "Recall", "F1-score", "FPR (ниже = лучше)"]
    colors = ["#4c9be8", "#f39c12", "#2ecc71"]

    x = np.arange(len(metrics))
    width = 0.25 if len(results) >= 3 else 0.32
    fig, ax = plt.subplots(figsize=(10, 5.2), dpi=150)
    for i, r in enumerate(results):
        vals = [r[m] for m in metrics]
        offset = (i - (len(results) - 1) / 2) * width
        bars = ax.bar(x + offset, vals, width, label=r["model"], color=colors[i % len(colors)])
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.015, f"{v:.2f}", ha="center", va="bottom", fontsize=9)
    ax.set_xticks(x)
    ax.set_xticklabels(titles, fontsize=11)
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Значение метрики")
    ax.set_title("Сравнение подходов обнаружения вторжений (CSE-CIC-IDS2018)")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(out_dir, "01_metrics_comparison.png"))
    plt.close()

    # 2. Матрицы ошибок
    fig, axes = plt.subplots(1, len(results), figsize=(4.3 * len(results), 3.9), dpi=150)
    if len(results) == 1:
        axes = [axes]
    for ax, r in zip(axes, results):
        cm = np.array([[r["tn"], r["fp"]], [r["fn"], r["tp"]]])
        im = ax.imshow(cm, cmap="Blues")
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Benign", "Attack"])
        ax.set_yticklabels(["Benign", "Attack"])
        ax.set_xlabel("Предсказание")
        ax.set_ylabel("Истина")
        ax.set_title(r["model"])
        for row_i in range(2):
            for col_i in range(2):
                val = cm[row_i, col_i]
                ax.text(
                    col_i, row_i, str(val),
                    ha="center", va="center",
                    color="white" if val > cm.max() * 0.5 else "black",
                    fontsize=12, fontweight="bold",
                )
    plt.tight_layout()
    plt.savefig(os.path.join(out_dir, "02_confusion_matrices.png"))
    plt.close()

    # 3. Воронка фильтрации гибридной IDS
    fig, ax = plt.subplots(figsize=(8.8, 4.4), dpi=150)
    stages = list(funnel.keys())
    vals = list(funnel.values())
    bar_colors = ["#5dade2", "#58d68d", "#f5b041", "#ec7063", "#af7ac5"][:len(stages)]
    bars = ax.barh(stages[::-1], vals[::-1], color=bar_colors[::-1])
    for b, v in zip(bars, vals[::-1]):
        ax.text(v + max(vals) * 0.015, b.get_y() + b.get_height() / 2, str(v), va="center", fontsize=10, fontweight="bold")
    ax.set_title("Воронка обработки событий в гибридной IDS 2.0 (Эвристики + LLM)")
    ax.set_xlabel("Количество потоков")
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    ax.set_xlim(0, max(vals) * 1.18)
    plt.tight_layout()
    plt.savefig(os.path.join(out_dir, "03_hybrid_funnel.png"))
    plt.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", default="dataset/balanced_universal.csv")
    parser.add_argument("--rows", type=int, default=2000, help="Сколько строк оценить")
    parser.add_argument("--llm-limit", type=int, default=80, help="Макс. число прямых запросов к LLM (остальные из кэша/эвристики)")
    parser.add_argument("--out", default="report_artifacts")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    cfg = load_config("config.json")
    rules = load_rules(cfg.get("app", {}).get("rules_file", "rules.json"))

    print(f"Загрузка {args.csv} (до {args.rows} строк)...")
    df = pd.read_csv(args.csv, nrows=args.rows, low_memory=False)
    df = df[df["Label"].astype(str).str.lower() != "label"].reset_index(drop=True)
    y_true_bin = [0 if str(lbl).strip().lower() == "benign" else 1 for lbl in df["Label"]]
    print(f"Загружено {len(df)} строк. Распределение (топ-6):")
    for k, v in Counter(df["Label"]).most_common(6):
        print(f"  {k}: {v}")

    results = []

    # 1. Baseline XGBoost
    xgb_res = eval_legacy_xgboost(df, y_true_bin)
    if xgb_res:
        results.append(xgb_res)
        print(f"\n[XGBoost] P={xgb_res['precision']} R={xgb_res['recall']} F1={xgb_res['f1']} FPR={xgb_res['fpr']} ({xgb_res['avg_latency_ms']} мс/строку)")

    # 2. Только эвристики (Слой 1)
    heur = HeuristicEngine(rules, cfg)
    alerts = []
    y_heur = []
    t0 = time.perf_counter()
    for i, row in enumerate(df.to_dict(orient="records"), start=1):
        a = heur.evaluate_csv_row(row, i)
        alerts.append(a)
        y_heur.append(1 if a is not None else 0)
    dt_heur_ms = (time.perf_counter() - t0) * 1000

    heur_res = calc_metrics(y_true_bin, y_heur)
    heur_res["model"] = "Heuristics (Слой 1)"
    heur_res["avg_latency_ms"] = round(dt_heur_ms / max(len(df), 1), 4)
    heur_res["total_time_s"] = round(dt_heur_ms / 1000.0, 2)
    results.append(heur_res)
    print(f"[Heuristics] P={heur_res['precision']} R={heur_res['recall']} F1={heur_res['f1']} FPR={heur_res['fpr']} ({heur_res['avg_latency_ms']} мс/строку)")

    # 3. Гибрид: Эвристики + LLM (Слой 1 + Слой 2)
    llm = LLMAnalyzer(cfg)
    y_hybrid = list(y_heur)
    flagged_indices = [idx for idx, a in enumerate(alerts) if a is not None]
    print(f"\n[Hybrid LLM] Помечено эвристиками: {len(flagged_indices)} из {len(df)} строк.")
    print(f"Отправляю уникальные паттерны в LLM (лимит прямых вызовов: {args.llm_limit})...")

    direct_calls = 0
    cache_hits = 0
    suppressed_fp = 0
    confirmed_atk = 0
    t_llm_start = time.perf_counter()

    for idx in flagged_indices:
        a = alerts[idx]
        # Проверяем, есть ли уже в кэше
        in_cache = a.cache_key in llm._cache if a.cache_key else False
        if not in_cache and direct_calls >= args.llm_limit:
            continue
        res = llm.analyze_sync(a, use_cache=True)
        if res.get("llm_status") == "cached":
            cache_hits += 1
        elif res.get("llm_status") == "done":
            direct_calls += 1
        if res.get("llm_verdict") == "false_positive":
            y_hybrid[idx] = 0
            suppressed_fp += 1
        else:
            confirmed_atk += 1
        if (direct_calls + cache_hits) % 25 == 0:
            print(f"  обработано {direct_calls + cache_hits}/{len(flagged_indices)} (прямых вызовов LLM: {direct_calls}, кэш: {cache_hits})")

    dt_llm_s = time.perf_counter() - t_llm_start
    hyb_res = calc_metrics(y_true_bin, y_hybrid)
    hyb_res["model"] = f"Hybrid + LLM ({cfg['llm'].get('ollama_model', 'LLM')})"
    hyb_res["avg_latency_ms"] = round((dt_heur_ms + dt_llm_s * 1000) / max(len(df), 1), 3)
    hyb_res["total_time_s"] = round((dt_heur_ms / 1000.0) + dt_llm_s, 2)
    hyb_res["llm_direct_calls"] = direct_calls
    hyb_res["llm_cache_hits"] = cache_hits
    hyb_res["llm_suppressed_fp"] = suppressed_fp
    results.append(hyb_res)
    print(f"\n[Hybrid + LLM] P={hyb_res['precision']} R={hyb_res['recall']} F1={hyb_res['f1']} FPR={hyb_res['fpr']} | подавлено FP: {suppressed_fp} | кэш: {cache_hits}")

    # Сохранение таблиц
    summary_df = pd.DataFrame(results)
    summary_df.to_csv(os.path.join(args.out, "metrics_summary.csv"), index=False, encoding="utf-8-sig")
    with open(os.path.join(args.out, "metrics_summary.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    funnel = {
        "Всего потоков": len(df),
        "Отсеяно эвристикой (Benign)": len(df) - len(flagged_indices),
        "Помечено эвристикой": len(flagged_indices),
        "Подтв. / подозр. (LLM)": confirmed_atk,
        "Подавлено FP (LLM)": suppressed_fp,
    }
    plot_charts(results, funnel, args.out)

    print("\n" + "=" * 60)
    print("ИТОГОВАЯ ТАБЛИЦА:")
    print(summary_df[["model", "accuracy", "precision", "recall", "f1", "fpr", "avg_latency_ms"]].to_string(index=False))
    print(f"\nФайлы и графики сохранены в папку: {args.out}/")
    print("=" * 60)


if __name__ == "__main__":
    main()