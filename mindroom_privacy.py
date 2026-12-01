# Copyright 2026 MindRoom contributors
#
# SPDX-License-Identifier: AGPL-3.0-only
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, version 3 of the License.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""Privacy filtering and process-local aggregate metrics for MindRoom Sygnal."""

from __future__ import annotations

import hmac
import ipaddress
import logging
import os
import re
import sys
import threading
import time
import traceback
from collections import OrderedDict
from typing import TYPE_CHECKING

from prometheus_client import REGISTRY, Counter
from prometheus_client.core import GaugeMetricFamily

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

# Stock GcmPushkin appends the upstream response repr after this marker.
_UPSTREAM_ERROR_BODY = re.compile(r"""(?<![A-Za-z0-9_])Error:\s*['"].*""", re.DOTALL)
_MATRIX_SERVER = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*(?::\d+)?"
_REDACTIONS = tuple(
    (re.compile(pattern), replacement)
    for pattern, replacement in (
        (r"APNs-ID:\S+", "APNs-ID:[redacted]"),
        (r"APNs token \S+", "APNs token [redacted]"),
        (r"Reg IDs? (?!\[redacted\])\[[^\]]*\]", "Reg IDs [redacted]"),
        (r"Reg ID '[^']*'", "Reg ID [redacted]"),
        (r"pushkey \S+", "pushkey [redacted]"),
        (r"""projects/[^/\s'"]+/messages/[^\s'"]+""", "projects/[redacted]/messages/[redacted]"),
        (r"Bearer\s+\S+", "Bearer [redacted]"),
        (r"(?<![\w.!@#$=+/-])(room|event):(?!None\b)\S+", r"\1:[redacted]"),
        (r"![A-Za-z0-9._=/-]{6,}(?::[A-Za-z0-9.-]+(?::\d+)?)?", "[redacted-room]"),
        (r"\$[A-Za-z0-9._=+/-]{12,}(?::[A-Za-z0-9.-]+(?::\d+)?)?", "[redacted-event]"),
        (rf"@[A-Za-z0-9._=+/-]+:{_MATRIX_SERVER}", "[redacted-user]"),
        (rf"#[A-Za-z0-9._=+/-]+:{_MATRIX_SERVER}", "[redacted-alias]"),
        (r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{8,}:APA91b[A-Za-z0-9_-]{20,}", "[redacted-token]"),
        (r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{16,}:[A-Za-z0-9_-]{64,}", "[redacted-token]"),
        (r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "[redacted-token]"),
        (r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])", "[redacted-token]"),
        (r"\b[0-9a-fA-F]{64,}\b", "[redacted-token]"),
    )
)
_IPV4_CANDIDATE = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
_IPV6_CANDIDATE = rf"(?:[0-9a-f]{{0,4}}:){{2,8}}(?:{_IPV4_CANDIDATE}|[0-9a-f]{{0,4}})(?:%[0-9a-z_.~-]+)?"
_IP_CANDIDATES = re.compile(
    rf"\[(?:{_IPV6_CANDIDATE}|{_IPV4_CANDIDATE})\]|"
    rf"(?<![\w:])(?:{_IPV6_CANDIDATE}|(?P<label>[a-z_][a-z0-9_]*:){_IPV6_CANDIDATE})(?![\w:]|\.\w)|"
    rf"(?<![\w.]){_IPV4_CANDIDATE}(?!\w|\.\w)",
    re.IGNORECASE,
)


def _redact_ip(match: re.Match[str]) -> str:
    label = match["label"] or ""
    candidate = match[0][len(label) :]
    try:
        ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        return match[0]
    return f"{label}[redacted-ip]"


def scrub_text(text: str) -> str:
    """Replace recognizable tokens and network/Matrix identifiers in log text."""
    text = _UPSTREAM_ERROR_BODY.sub("Error: [redacted]", text)
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return _IP_CANDIDATES.sub(_redact_ip, text)


_TWISTED_LOGGING_LOCK = threading.Lock()
_twisted_logging_started = False


def _disable_twisted_raw_stderr() -> None:
    # Twice is not a no-op: Twisted 24.7.0 logs a warning on repeated begins.
    global _twisted_logging_started
    with _TWISTED_LOGGING_LOCK:
        if _twisted_logging_started:
            return
        try:
            from twisted.logger import globalLogBeginner
        except ImportError:
            return
        # Sygnal starts its PythonLoggingObserver after constructing the filters.
        globalLogBeginner.beginLoggingTo([], redirectStandardIO=False, discardBuffer=True)
        _twisted_logging_started = True


class PrivacyScrubFilter(logging.Filter):
    """Scrub formatted records and tracebacks at each logging output handler."""

    def __init__(self, name: str = "") -> None:
        super().__init__(name)
        _disable_twisted_raw_stderr()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            message = "[unformattable log record]"
        record.msg = scrub_text(message)
        record.args = ()
        if record.exc_info:
            exc_info = sys.exc_info() if record.exc_info is True else record.exc_info
            record.exc_text = "".join(traceback.format_exception(*exc_info)).rstrip("\n")
            record.exc_info = None
        if record.exc_text:
            record.exc_text = scrub_text(record.exc_text)
        if record.stack_info:
            record.stack_info = scrub_text(record.stack_info)
        return True


_PLATFORMS = ("ios", "android")
_KINDS = ("event", "badge", "ring")
_DAY = 24 * 60 * 60
_WEEK = 7 * _DAY


class _ActiveDeviceTracker:
    """Keep bounded, last-seen device digests, never pushkeys or stable IDs."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic, max_entries: int = 100_000) -> None:
        self._key = os.urandom(32)
        self._lock = threading.Lock()
        self._clock = clock
        self._max_entries = max_entries
        self._devices: dict[str, OrderedDict[bytes, float]] = {platform: OrderedDict() for platform in _PLATFORMS}

    @staticmethod
    def _prune(devices: OrderedDict[bytes, float], cutoff: float) -> None:
        while devices and next(iter(devices.values())) < cutoff:
            devices.popitem(last=False)

    def _record(self, platform: str, pushkey: str) -> None:
        if not isinstance(pushkey, str) or not pushkey:
            return
        try:
            digest = hmac.digest(self._key, pushkey.encode("utf-8"), "sha256")[:8]
        except UnicodeEncodeError:
            # A malformed identifier must not make instrumentation fail dispatch.
            return
        with self._lock:
            now = self._clock()
            devices = self._devices[platform]
            self._prune(devices, now - _WEEK)
            devices[digest] = now
            devices.move_to_end(digest)
            if len(devices) > self._max_entries:
                devices.popitem(last=False)

    def _counts(self) -> dict[str, tuple[int, int]]:
        with self._lock:
            now = self._clock()
            counts = {}
            for platform, devices in self._devices.items():
                self._prune(devices, now - _WEEK)
                counts[platform] = (sum(last_seen >= now - _DAY for last_seen in devices.values()), len(devices))
            return counts


class _ActiveDeviceCollector:
    def __init__(self, tracker: _ActiveDeviceTracker) -> None:
        self._tracker = tracker

    def collect(self) -> Iterator[GaugeMetricFamily]:
        family = GaugeMetricFamily(
            "mindroom_sygnal_active_devices",
            "Estimated distinct device registrations targeted in the rolling window "
            "(bounded ephemeral RAM-only keyed hash, resets on restart)",
            labels=["platform", "window"],
        )
        for platform, (count_24h, count_7d) in self._tracker._counts().items():
            family.add_metric([platform, "24h"], count_24h)
            family.add_metric([platform, "7d"], count_7d)
        yield family


_PUSHES = Counter(
    "mindroom_sygnal_pushes_total", "Total push notifications dispatched by MindRoom pushkins", ["platform", "kind"]
)
_ACTIVE_DEVICES = _ActiveDeviceTracker()
REGISTRY.register(_ActiveDeviceCollector(_ACTIVE_DEVICES))


def record_push(platform: str, pushkey: str, kind: str) -> None:
    """Count a dispatch once and refresh its device's last-seen time in memory."""
    if platform not in _PLATFORMS or kind not in _KINDS:
        return  # Never publish unbounded or identifier-bearing labels.
    _PUSHES.labels(platform=platform, kind=kind).inc()
    _ACTIVE_DEVICES._record(platform, pushkey)
