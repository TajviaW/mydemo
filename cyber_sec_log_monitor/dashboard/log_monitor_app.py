"""Dash dashboard for cybersecurity log monitoring demo."""
from __future__ import annotations

from pathlib import Path

import dash
from dash import Dash, dash_table, dcc, html
import plotly.express as px

from src.log_analytics import DetectionConfig, enrich_logs, load_logs, summarize

BASE_DIR = Path(__file__).resolve().parents[1]


def load_data(cfg: DetectionConfig):
    logs = load_logs(BASE_DIR / "data" / "sample_logs.csv")
    enriched = enrich_logs(logs, cfg)
    return enriched


def make_severity_chart(df):
    counts = df.groupby("Severity").size().reset_index(name="Count")
    fig = px.bar(counts, x="Severity", y="Count", title="Events by Severity", color="Severity")
    fig.update_layout(template="plotly_white")
    return fig


def make_event_chart(df):
    counts = df.groupby("EventType").size().reset_index(name="Count")
    fig = px.bar(counts, x="EventType", y="Count", title="Top Event Types", color="EventType")
    fig.update_layout(template="plotly_white")
    return fig


cfg = DetectionConfig()
logs_df = load_data(cfg)
metrics = summarize(logs_df)

app: Dash = dash.Dash(__name__)
app.layout = html.Div(
    [
        html.H1("Cyber Security Log Monitor"),
        html.Div(
            [
                html.Div([html.H4("Total Events"), html.P(metrics["total_events"])], className="card"),
                html.Div([html.H4("Critical"), html.P(metrics["critical"])], className="card"),
                html.Div([html.H4("Exfil Suspects"), html.P(metrics["exfil"])], className="card"),
                html.Div([html.H4("Brute Force"), html.P(metrics["bruteforce"])], className="card"),
            ],
            className="cards",
        ),
        dcc.Graph(figure=make_severity_chart(logs_df)),
        dcc.Graph(figure=make_event_chart(logs_df)),
        html.H3("Latest Alerts"),
        dash_table.DataTable(
            data=logs_df[logs_df["IsCritical"]][
                ["Timestamp", "Host", "Service", "EventType", "Severity", "Message", "BytesOut"]
            ]
            .sort_values("Timestamp", ascending=False)
            .to_dict("records"),
            columns=[{"name": col, "id": col} for col in ["Timestamp", "Host", "Service", "EventType", "Severity", "Message", "BytesOut"]],
            style_table={"overflowX": "auto"},
            style_cell={"textAlign": "left", "minWidth": 120},
        ),
    ]
)


if __name__ == "__main__":
    app.run_server(debug=True)
