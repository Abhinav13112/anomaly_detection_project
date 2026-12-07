import os
import pandas as pd
from src.log_parser import parse_log_file, ParseReport


class LogPreprocessor:
    """Loads and normalizes log files across supported formats into a unified DataFrame."""

    def __init__(self, input_file: str = "data/logs.csv"):
        self.input_file = input_file
        self.last_report: ParseReport | None = None

    def load_and_preprocess(self) -> pd.DataFrame:
        """Loads a log file (.csv, .log, .txt, .json/.jsonl) and normalizes columns."""
        if not os.path.exists(self.input_file):
            raise FileNotFoundError(
                f"Log file '{self.input_file}' not found. Upload a valid log file or run log_collector.py first."
            )

        df, report = parse_log_file(self.input_file)
        self.last_report = report
        return df

    @staticmethod
    def preprocess_records(df: pd.DataFrame) -> pd.DataFrame:
        """Normalizes an in-memory DataFrame (used by live monitoring and tests)."""
        df = df.copy()
        if "timestamp" not in df.columns:
            df["timestamp"] = pd.Timestamp.now().floor("s")
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce").fillna(pd.Timestamp.now().floor("s"))
        df["ip_address"] = df.get("ip_address", pd.Series(["unknown"] * len(df))).fillna("unknown").astype(str)
        df["message"] = df.get("message", pd.Series([""] * len(df))).fillna("").astype(str)
        df["status_code"] = pd.to_numeric(
            df.get("status_code", pd.Series([0] * len(df))), errors="coerce"
        ).fillna(0).astype(int)
        df["hour"] = df["timestamp"].dt.hour
        df["day_of_week"] = df["timestamp"].dt.dayofweek
        return df


if __name__ == "__main__":
    preprocessor = LogPreprocessor()
    df = preprocessor.load_and_preprocess()
    print(df.head())
    print(preprocessor.last_report)
