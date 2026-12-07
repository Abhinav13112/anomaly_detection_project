import os
import time
from src.log_collector import LogCollector
from src.pre import LogPreprocessor
from src.feature_extractor import FeatureExtractor
from src.anomaly_detector import AnomalyDetector
from src.alert_system import AlertSystem
from src.database import add_analysis_run, get_setting
from train import run_training


def main():
    print("+" + "-" * 48 + "+")
    print("|   AI-Driven Anomaly Detection System Starting  |")
    print("+" + "-" * 48 + "+\n")

    models_dir = "models"
    required_files = ["vectorizer.pkl", "encoder.pkl", "svd.pkl", "model.pkl"]
    models_exist = all(os.path.exists(os.path.join(models_dir, f)) for f in required_files)

    if not models_exist:
        print("Pre-trained models not found. Initializing training...")
        run_training()
    else:
        print("Found existing models. Skipping training phase.\n")

    data_path = "data/logs.csv"
    t0 = time.perf_counter()

    print(">>> PHASE 1: Data Collection (Incoming Logs)")
    collector = LogCollector(data_path)
    collector.generate_synthetic_logs(num_logs=500, anomaly_ratio=0.10, seed=123)
    print("")

    print(">>> PHASE 2: Preprocessing")
    preprocessor = LogPreprocessor(data_path)
    df = preprocessor.load_and_preprocess()
    print("")

    print(">>> PHASE 3: Feature Extraction (Loading Saved Transformers)")
    extractor = FeatureExtractor(models_dir=models_dir)
    extractor.load()
    features = extractor.transform(df)
    print("")

    print(">>> PHASE 4: AI Model Evaluation & Evidence Extraction")
    threshold = float(get_setting("detection_threshold", "0.08"))
    detector = AnomalyDetector(models_dir=models_dir)
    detector.load()
    anomalies = detector.detect(features, threshold=threshold)
    detailed_threats = detector.analyze_threats(
        df, anomalies, features, extractor=extractor, threshold=threshold
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print("")

    total_logs = len(df)
    anomalies_count = len(detailed_threats)
    avg_signal = (
        sum(t["confidence"] for t in detailed_threats) / anomalies_count
        if anomalies_count > 0
        else 0.0
    )
    risk_score = min(max((anomalies_count / total_logs) * 300.0, 2.0), 99.0) if total_logs > 0 else 0.0

    analysis_id = add_analysis_run(
        filename=os.path.basename(data_path),
        total_logs=total_logs,
        anomalies_count=anomalies_count,
        accuracy=avg_signal,
        risk_score=risk_score,
        processing_ms=elapsed_ms,
        source_format=preprocessor.last_report.detected_format if preprocessor.last_report else "Structured CSV",
        skipped_rows=preprocessor.last_report.skipped_rows if preprocessor.last_report else 0,
    )

    print(">>> PHASE 5: Alert Generation")
    alerter = AlertSystem()
    alerter.generate_alerts(df, anomalies, analysis_id=analysis_id, save_to_db=True, detailed_threats=detailed_threats)


if __name__ == "__main__":
    project_root = os.path.dirname(os.path.abspath(__file__))
    os.chdir(project_root)
    main()
