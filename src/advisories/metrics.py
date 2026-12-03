"""Prometheus / OpenMetrics figures."""

from __future__ import annotations

from collections.abc import Callable, Iterator

from prometheus_client import CollectorRegistry, Counter, Histogram
from prometheus_client.core import GaugeMetricFamily, Metric
from prometheus_client.exposition import choose_encoder
from prometheus_client.registry import Collector

from advisories import __version__
from advisories.store import Mirror
from advisories.timeutil import from_iso


def _stamp(text: str | None) -> float:
    return from_iso(text).timestamp() if text else 0.0


class _MirrorCollector(Collector):
    """State of the mirror, read when the figures are collected."""

    def __init__(self, mirror: Mirror, refreshing: Callable[[], bool]) -> None:
        self._mirror = mirror
        self._refreshing = refreshing

    def collect(self) -> Iterator[Metric]:
        records = GaugeMetricFamily(
            "advisories_source_records", "Records held per ecosystem.", labels=["ecosystem"]
        )
        success = GaugeMetricFamily(
            "advisories_source_last_success_timestamp_seconds",
            "Time of the last successful refresh per ecosystem (0: never).",
            labels=["ecosystem"],
        )
        failed = GaugeMetricFamily(
            "advisories_source_last_attempt_failed",
            "1 if the last refresh attempt of the ecosystem failed.",
            labels=["ecosystem"],
        )
        feed_records = GaugeMetricFamily(
            "advisories_feed_records", "Entries held per enrichment feed.", labels=["feed"]
        )
        feed_success = GaugeMetricFamily(
            "advisories_feed_last_success_timestamp_seconds",
            "Time of the last successful refresh per enrichment feed (0: never).",
            labels=["feed"],
        )
        with self._mirror.view() as view:
            for source in view.sources.values():
                records.add_metric([source.name], source.records)
                success.add_metric([source.name], _stamp(source.updated))
                failed.add_metric([source.name], 1.0 if source.error else 0.0)
            for feed in view.feeds().values():
                feed_records.add_metric([feed.name], feed.records)
                feed_success.add_metric([feed.name], _stamp(feed.updated))
        yield records
        yield success
        yield failed
        yield feed_records
        yield feed_success
        yield GaugeMetricFamily(
            "advisories_refresh_running",
            "1 while a refresh is running.",
            value=1.0 if self._refreshing() else 0.0,
        )
        info = GaugeMetricFamily("advisories_build_info", "Version.", labels=["version"])
        info.add_metric([__version__], 1.0)
        yield info


class Metrics:
    def __init__(self, mirror: Mirror, refreshing: Callable[[], bool]) -> None:
        self.registry = CollectorRegistry()
        self.registry.register(_MirrorCollector(mirror, refreshing))
        self.requests = Counter(
            "advisories_http_requests",
            "HTTP requests.",
            ["route", "method", "status"],
            registry=self.registry,
        )
        self.duration = Histogram(
            "advisories_http_request_duration_seconds",
            "Time to answer an HTTP request.",
            ["route"],
            buckets=(0.005, 0.025, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30),
            registry=self.registry,
        )
        self.packages = Counter(
            "advisories_packages",
            "Packages looked up, by endpoint and by the path that answered.",
            ["endpoint", "source"],
            registry=self.registry,
        )
        self.rejected = Counter(
            "advisories_rejected_requests",
            "Requests refused before they were answered.",
            ["reason"],
            registry=self.registry,
        )

    def render(self, accept: str) -> tuple[bytes, str]:
        encoder, content_type = choose_encoder(accept)
        return encoder(self.registry), content_type
