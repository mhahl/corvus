"""Atomic Prometheus textfile metrics writer for Corvus DR jobs and checks."""
from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class MetricSample:
    name: str
    help_text: str
    metric_type: str  # "gauge" | "counter"
    value: int | float
    labels: dict[str, str] = field(default_factory=dict)


def _escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def format_prometheus_metrics(samples: list[MetricSample]) -> str:
    lines: list[str] = []
    seen_headers: set[str] = set()
    for sample in samples:
        if sample.name not in seen_headers:
            lines.append(f"# HELP {sample.name} {sample.help_text}")
            lines.append(f"# TYPE {sample.name} {sample.metric_type}")
            seen_headers.add(sample.name)
        if sample.labels:
            label_str = ",".join(
                f'{k}="{_escape_label_value(str(v))}"' for k, v in sorted(sample.labels.items())
            )
            lines.append(f"{sample.name}{{{label_str}}} {sample.value}")
        else:
            lines.append(f"{sample.name} {sample.value}")
    return "\n".join(lines) + "\n"


def write_prometheus_metrics(metrics_path: Path, samples: list[MetricSample]) -> None:
    """Atomically write Prometheus textfile metrics (.prom) for node_exporter or scraping."""
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = format_prometheus_metrics(samples).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{metrics_path.name}.", suffix=".tmp", dir=str(metrics_path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as fh:
            fh.write(rendered)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, metrics_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
