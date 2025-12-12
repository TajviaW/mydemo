# Cyber Security Log Monitor

Fun, flashy, and DSPM-friendly—this repo ships a full cybersecurity log monitoring story ready for demos. You get synthetic VPN, SMTP, DB, and HTTP events, detection helpers, and an interactive Dash dashboard that spotlights threats in seconds.

## Why It's Awesome
- **Universal log schema** that works with SIEMs, DSPM scanners, and notebook workflows.
- **Signal fusion**: brute-force streaks, malware hits, exfil bytes, and anomaly counts in one place.
- **Dashboard-first**: launch `dashboard/log_monitor_app.py` to display cards, charts, and alert tables.
- **Safe sample data**: `data/sample_logs.csv` keeps the entire setup air-gapped friendly.

## Quickstart
```bash
cd cyber_sec_log_monitor
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python dashboard/log_monitor_app.py
```

## Repo Map
- `data/` – curated CSV log feed
- `src/log_analytics.py` – parsing, enrichment, severity scoring
- `dashboard/log_monitor_app.py` – Dash UI with KPIs, sparkline charts, and latest alerts

Swap in your real log exports to show how DSPM policies light up around cyber telemetry.
