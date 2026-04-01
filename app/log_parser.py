"""
log_parser.py
─────────────
Parses raw server log lines (Apache/Nginx/Custom) into a
structured Pandas DataFrame with engineered features ready
for the Isolation Forest model.
"""

import re
import pandas as pd
import numpy as np
from datetime import datetime
from typing import Optional


# ── Regex patterns ──────────────────────────────────────────────────────────
APACHE_PATTERN = re.compile(
    r'(?P<ip>\S+)\s+-\s+-\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\S+)\s*'
    r'(?:"(?P<referrer>[^"]*)")?\s*'
    r'(?:"(?P<user_agent>[^"]*)")?'
)

CUSTOM_PATTERN = re.compile(
    r'(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+'
    r'(?P<level>\w+)\s+'
    r'(?P<message>.+)'
)


def parse_apache_log(line: str) -> Optional[dict]:
    """Parse a single Apache/Nginx combined log format line."""
    m = APACHE_PATTERN.match(line.strip())
    if not m:
        return None
    size = m.group("size")
    return {
        "ip":         m.group("ip"),
        "timestamp":  m.group("timestamp"),
        "method":     m.group("method"),
        "path":       m.group("path"),
        "status":     int(m.group("status")),
        "size":       int(size) if size.isdigit() else 0,
        "referrer":   m.group("referrer") or "-",
        "user_agent": m.group("user_agent") or "-",
    }


def parse_custom_log(line: str) -> Optional[dict]:
    """Parse a custom timestamp-level-message log line."""
    m = CUSTOM_PATTERN.match(line.strip())
    if not m:
        return None
    return {
        "timestamp": m.group("timestamp"),
        "level":     m.group("level"),
        "message":   m.group("message"),
    }


def load_logs(filepath: str) -> pd.DataFrame:
    """
    Auto-detect log format, parse all lines and return a raw DataFrame.
    Lines that don't match are silently skipped.
    """
    rows = []
    with open(filepath, "r", errors="replace") as fh:
        for line in fh:
            row = parse_apache_log(line) or parse_custom_log(line)
            if row:
                rows.append(row)
    if not rows:
        raise ValueError(f"No parseable log lines found in {filepath}")
    return pd.DataFrame(rows)


# ── Feature engineering ─────────────────────────────────────────────────────
def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Convert raw parsed columns into numeric features for the model.

    Features produced
    ─────────────────
    hour            – hour of day (0-23)
    minute          – minute of hour (0-59)
    day_of_week     – 0=Mon … 6=Sun
    is_weekend      – 1 if Sat/Sun
    status_code     – HTTP status integer (0 if not present)
    is_4xx          – client error flag
    is_5xx          – server error flag
    response_size   – bytes (0 if not present)
    method_enc      – GET=0 POST=1 PUT=2 DELETE=3 OTHER=4
    path_depth      – number of '/' in URL path
    path_length     – character length of path
    is_suspicious_path – 1 if path contains common attack patterns
    ip_request_rate – requests from same IP in same minute (rolling)
    error_rate_1min – fraction of 4xx/5xx in last 60s window
    size_zscore     – z-score of response size
    level_enc       – ERROR=2 WARNING=1 INFO=0 (custom logs)
    """
    out = pd.DataFrame()

    # ── Timestamp ────────────────────────────────────────────────────────────
    ts = _parse_timestamps(df)
    out["hour"]        = ts.dt.hour
    out["minute"]      = ts.dt.minute
    out["day_of_week"] = ts.dt.dayofweek
    out["is_weekend"]  = (out["day_of_week"] >= 5).astype(int)

    # ── HTTP fields (Apache/Nginx) ───────────────────────────────────────────
    if "status" in df.columns:
        out["status_code"]    = pd.to_numeric(df["status"], errors="coerce").fillna(0).astype(int)
        out["is_4xx"]         = ((out["status_code"] >= 400) & (out["status_code"] < 500)).astype(int)
        out["is_5xx"]         = (out["status_code"] >= 500).astype(int)
    else:
        out["status_code"] = 0
        out["is_4xx"]      = 0
        out["is_5xx"]      = 0

    if "size" in df.columns:
        out["response_size"] = pd.to_numeric(df["size"], errors="coerce").fillna(0)
    else:
        out["response_size"] = 0

    if "method" in df.columns:
        method_map = {"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3}
        out["method_enc"] = df["method"].map(method_map).fillna(4).astype(int)
    else:
        out["method_enc"] = 0

    if "path" in df.columns:
        out["path_depth"]  = df["path"].str.count("/").fillna(0).astype(int)
        out["path_length"] = df["path"].str.len().fillna(0).astype(int)
        suspicious = r"(\.\.\/|etc\/passwd|cmd=|exec\(|<script|union.*select|drop\s+table)"
        out["is_suspicious_path"] = df["path"].str.contains(
            suspicious, case=False, regex=True, na=False
        ).astype(int)
    else:
        out["path_depth"]         = 0
        out["path_length"]        = 0
        out["is_suspicious_path"] = 0

    # ── Rolling / aggregated features ───────────────────────────────────────
    out["ip_request_rate"] = _ip_request_rate(df, ts)
    out["error_rate_1min"] = _error_rate(out, ts)

    # ── Z-score of response size ─────────────────────────────────────────────
    std = out["response_size"].std()
    if std > 0:
        out["size_zscore"] = (out["response_size"] - out["response_size"].mean()) / std
    else:
        out["size_zscore"] = 0.0

    # ── Custom log level ─────────────────────────────────────────────────────
    if "level" in df.columns:
        level_map = {"INFO": 0, "DEBUG": 0, "WARNING": 1, "WARN": 1, "ERROR": 2, "CRITICAL": 2}
        out["level_enc"] = df["level"].str.upper().map(level_map).fillna(0).astype(int)
    else:
        out["level_enc"] = 0

    return out.fillna(0)


# ── Private helpers ──────────────────────────────────────────────────────────
def _parse_timestamps(df: pd.DataFrame) -> pd.Series:
    """Try multiple timestamp formats and return a DatetimeSeries."""
    ts_col = df["timestamp"] if "timestamp" in df.columns else pd.Series([""] * len(df))
    formats = [
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ]
    for fmt in formats:
        try:
            parsed = pd.to_datetime(ts_col, format=fmt, errors="coerce", utc=True)
            if parsed.notna().sum() > len(df) * 0.5:
                return parsed.dt.tz_localize(None)
        except Exception:
            continue
    # Fallback: let pandas infer
    return pd.to_datetime(ts_col, errors="coerce", utc=True).dt.tz_localize(None).fillna(
        pd.Timestamp("2024-01-01")
    )


def _ip_request_rate(df: pd.DataFrame, ts: pd.Series) -> pd.Series:
    """Count how many requests each IP made in the same minute window."""
    if "ip" not in df.columns:
        return pd.Series(np.ones(len(df)))
    temp = pd.DataFrame({"ip": df["ip"].values, "ts": ts.values})
    temp["minute_bucket"] = temp["ts"].dt.floor("1min")
    counts = temp.groupby(["ip", "minute_bucket"]).transform("count")["ts"]
    return counts.fillna(1)


def _error_rate(features: pd.DataFrame, ts: pd.Series) -> pd.Series:
    """Fraction of error requests in a rolling 1-minute window."""
    temp = pd.DataFrame({
        "is_error": (features["is_4xx"] | features["is_5xx"]).astype(int),
        "ts": ts.values
    }).set_index("ts").sort_index()
    if temp.index.isna().all():
        return pd.Series(np.zeros(len(features)))
    rolled = temp["is_error"].rolling("60s", min_periods=1).mean()
    return rolled.reset_index(drop=True).reindex(range(len(features))).fillna(0)
