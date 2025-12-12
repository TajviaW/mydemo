"""Cyber security log analytics helpers."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict

import pandas as pd


@dataclass
class DetectionConfig:
    brute_force_window: int = 5  # minutes
    brute_force_threshold: int = 4
    exfil_threshold: int = 10_000_000


def load_logs(csv_path: Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path, parse_dates=["Timestamp"])
    return df.sort_values("Timestamp").reset_index(drop=True)


def enrich_logs(df: pd.DataFrame, cfg: DetectionConfig | None = None) -> pd.DataFrame:
    cfg = cfg or DetectionConfig()
    df = df.copy()
    df["Minute"] = df["Timestamp"].dt.floor("min")

    vpn_mask = df["Service"] == "VPN"
    df.loc[vpn_mask, "FailedVPNWindow"] = (
        df[vpn_mask]
        .groupby("Minute")["EventType"]
        .transform(lambda col: (col == "LOGIN_FAIL").cumsum())
    )

    df["IsBruteForce"] = (
        (df["Service"] == "VPN")
        & df["EventType"].isin(["LOGIN_FAIL", "ACCOUNT_LOCK"])
        & df.groupby("Host")['EventType'].transform(lambda s: (s == "LOGIN_FAIL").rolling(cfg.brute_force_threshold, min_periods=1).sum() >= cfg.brute_force_threshold)
    )

    df["IsExfilSuspect"] = (df["EventType"] == "DATA_EXFIL") & (df["BytesOut"] >= cfg.exfil_threshold)
    df["IsCritical"] = df["Severity"].isin(["critical"]) | df["IsExfilSuspect"] | df["IsBruteForce"]
    return df


def summarize(df: pd.DataFrame) -> Dict[str, int]:
    return {
        "total_events": len(df),
        "critical": int(df["IsCritical"].sum()),
        "exfil": int(df["IsExfilSuspect"].sum()),
        "bruteforce": int(df["IsBruteForce"].sum()),
    }


def load_demo() -> pd.DataFrame:
    base = Path(__file__).resolve().parents[1]
    raw = load_logs(base / "data" / "sample_logs.csv")
    return enrich_logs(raw)


if __name__ == "__main__":
    print(load_demo().tail())
