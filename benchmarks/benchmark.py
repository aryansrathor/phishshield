import csv
import statistics
import time
from pathlib import Path

from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from backend.main import AnalyzeRequest, analyze_page

DATA_PATH = Path("data/urls.csv")


def main() -> None:
    if not DATA_PATH.exists():
        raise FileNotFoundError("data/urls.csv not found. Run collect_data first.")

    urls: list[str] = []
    labels: list[int] = []
    with DATA_PATH.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            urls.append(row["url"])
            labels.append(int(row["label"]))

    # Match train.py's exact split so we only benchmark on UNSEEN test URLs
    _, test_urls, _, y_true = train_test_split(
        urls, labels, test_size=0.2, random_state=42, stratify=labels
    )

    y_pred: list[int] = []
    latencies_ms: list[float] = []

    # Warm up model loading once before timing
    analyze_page(AnalyzeRequest(url="https://example.com"))

    for url in test_urls:
        start = time.perf_counter()
        res = analyze_page(AnalyzeRequest(url=url))
        elapsed_ms = (time.perf_counter() - start) * 1000
        latencies_ms.append(elapsed_ms)

        # Treat 'suspicious' or 'phishing' as a flagged alert (1)
        y_pred.append(1 if res.verdict in {"suspicious", "phishing"} else 0)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    latencies_sorted = sorted(latencies_ms)
    p95_ms = latencies_sorted[int(0.95 * (len(latencies_sorted) - 1))]

    print(f"=== PhishShield End-to-End Benchmark ({len(test_urls)} unseen URLs) ===")
    print(f"Precision:           {precision_score(y_true, y_pred):.2%}")
    print(f"Recall:              {recall_score(y_true, y_pred):.2%}")
    print(f"F1 Score:            {f1_score(y_true, y_pred):.2%}")
    print(f"False Positive Rate: {fpr:.2%} (FP={fp}, TN={tn})")
    print(f"Avg Latency:         {statistics.mean(latencies_ms):.2f} ms")
    print(f"p95 Latency:         {p95_ms:.2f} ms")


if __name__ == "__main__":
    main()
