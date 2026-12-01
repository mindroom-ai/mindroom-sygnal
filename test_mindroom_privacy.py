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
"""Logging redaction and ephemeral push metrics tests for Sygnal v0.17.0."""

import io
import logging
import subprocess
import sys
import unittest
from unittest.mock import patch

from prometheus_client import CollectorRegistry, Counter, generate_latest
from sygnal.utils import NotificationLoggerAdapter

from mindroom_privacy import PrivacyScrubFilter, _ActiveDeviceCollector, _ActiveDeviceTracker, record_push, scrub_text

_HEX_TOKEN = "a0" * 32
_B64_TOKEN = "U1lOVEhFVElDLVRPS0VOLUZPUi1SRURBQ1RJT04="
_APNS_B64_TOKEN = "aB3+" * 10 + "Xy0="
_FCM_TOKEN = "synthetic_key:APA91b" + "synthetic" * 4
_JWT = "eyJSyntheticHeader.SyntheticPayload.SyntheticSignature"
_ROOM = "!fixture-room:example.test:8448"
_EVENT = "$fixture-event+id:example.test:8448"
_DAY = 24 * 60 * 60


class ScrubTextTestCase(unittest.TestCase):
    def test_tokens_and_fcm_message_resource(self) -> None:
        for text, expected in (
            (f"APNs-ID:{_B64_TOKEN}", "APNs-ID:[redacted]"),
            (f"APNs token {_B64_TOKEN}", "APNs token [redacted]"),
            (f"standalone '{_HEX_TOKEN.upper()}'", "standalone '[redacted-token]'"),
            (f"standalone '{_APNS_B64_TOKEN}'", "standalone '[redacted-token]'"),
            (f"prefix{_APNS_B64_TOKEN}=", f"prefix{_APNS_B64_TOKEN}="),
            (f"Reg IDs ['{_FCM_TOKEN}', 'synthetic']", "Reg IDs [redacted]"),
            (f"Reg ID ['{_FCM_TOKEN}']", "Reg IDs [redacted]"),
            (f"Reg ID '{_FCM_TOKEN}'", "Reg ID [redacted]"),
            (f"pushkey {_B64_TOKEN}", "pushkey [redacted]"),
            (_FCM_TOKEN, "[redacted-token]"),
            ("_" * 16 + ":" + "t-" * 32, "[redacted-token]"),
            ("Bearer\tsecret-fixture", "Bearer [redacted]"),
            (_JWT, "[redacted-token]"),
            ('name="projects/example-test/messages/fixture:42"', 'name="projects/[redacted]/messages/[redacted]"'),
        ):
            with self.subTest(text=text):
                self.assertEqual(scrub_text(text), expected)
                self.assertEqual(scrub_text(expected), expected)

    def test_stock_gcm_error_response_is_redacted_in_full(self) -> None:
        for quote in ("'", '"'):
            with self.subTest(quote=quote):
                text = f"400 from server. Error: {quote}opaque response\nprivate detail{quote}"
                self.assertEqual(scrub_text(text), "400 from server. Error: [redacted]")
        self.assertEqual(
            scrub_text("""400 from server. Error: '{"body":"secret"}'"""), "400 from server. Error: [redacted]"
        )
        for python_error in ("KeyError: 'missing_key'", "ValueError: 'bar'"):
            self.assertEqual(scrub_text(python_error), python_error)

    def test_matrix_identifiers(self) -> None:
        self.assertEqual(scrub_text("room:None, event:None"), "room:None, event:None")
        self.assertEqual(scrub_text("room:!short, event:$short"), "room:[redacted] event:[redacted]")
        self.assertEqual(
            scrub_text("@alice:localhost #fixture:localhost:8448 @alice:localhost.example.test"),
            "[redacted-user] [redacted-alias] [redacted-user]",
        )
        self.assertEqual(scrub_text("alice@example.test #fixture localhost"), "alice@example.test #fixture localhost")
        self.assertEqual(scrub_text("@+15551234567:example.org"), "[redacted-user]")
        self.assertEqual(
            scrub_text("#c++:matrix.org @alice:matrix @alice:192.0.2.4 #room:localhost #room:192.0.2.4"),
            "[redacted-alias] [redacted-user] [redacted-user] [redacted-alias] [redacted-alias]",
        )
        self.assertEqual(
            scrub_text(f"{_ROOM} {_EVENT} @test-user:example.test:8448 #fixture:example.test"),
            "[redacted-room] [redacted-event] [redacted-user] [redacted-alias]",
        )

    def test_ip_addresses_not_timestamps_tracebacks_or_versions(self) -> None:
        self.assertEqual(
            scrub_text("192.0.2.5:8000 [2001:db8::1]:8000 2001:db8::2 [::1] ::ffff:198.51.100.7 2001:db8::a%fixture"),
            "[redacted-ip]:8000 [redacted-ip]:8000 [redacted-ip] [redacted-ip] [redacted-ip] [redacted-ip]",
        )
        self.assertEqual(scrub_text("source:2001:db8::2 [192.0.2.5]"), "source:[redacted-ip] [redacted-ip]")
        preserved = '12:34:56 2026-12-01T12:34:56.123Z 2026-12-01 12:34:56,123 file.py:123 File "file.py", line 123 0.17.0 999.999.999.999'
        self.assertEqual(scrub_text(preserved), preserved)


class PrivacyScrubFilterTestCase(unittest.TestCase):
    def test_notification_logger_adapter_formats_before_scrubbing(self) -> None:
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(PrivacyScrubFilter())
        logger = logging.getLogger("privacy-unit-test")
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        adapter = NotificationLoggerAdapter(logger, {"request_id": "request-fixture"})
        adapter.error("room:%s event:%s Reg IDs %r", _ROOM, _EVENT, [_FCM_TOKEN])
        self.assertEqual(stream.getvalue(), "[request-fixture] room:[redacted] event:[redacted] Reg IDs [redacted]\n")

    def test_unformattable_message_is_replaced_without_echoing_arguments(self) -> None:
        record = logging.makeLogRecord({"msg": "failed %d", "args": (_B64_TOKEN,)})
        self.assertTrue(PrivacyScrubFilter().filter(record))
        self.assertEqual(record.args, ())
        self.assertEqual(logging.Formatter().format(record), "[unformattable log record]")

    def test_exc_info_true_is_rendered_before_a_formatter_can_see_it(self) -> None:
        record = logging.makeLogRecord({"msg": "Bearer %s", "args": ("synthetic-password",), "exc_info": True})
        try:
            raise ValueError(f"APNs token {_B64_TOKEN} from 192.0.2.5")
        except ValueError:
            self.assertTrue(PrivacyScrubFilter().filter(record))
        self.assertEqual(record.msg, "Bearer [redacted]")
        self.assertEqual(record.args, ())
        self.assertIsNone(record.exc_info)
        formatted = logging.Formatter().format(record)
        self.assertIn("Traceback (most recent call last):", formatted)
        self.assertIn("ValueError: APNs token [redacted] from [redacted-ip]", formatted)
        self.assertNotIn(_B64_TOKEN, formatted)
        self.assertNotIn("192.0.2.5", formatted)

    def test_preformatted_exception_and_stack_are_scrubbed(self) -> None:
        record = logging.makeLogRecord({"msg": "test", "exc_text": f"failed: {_JWT}", "stack_info": f"room:{_ROOM}"})
        PrivacyScrubFilter().filter(record)
        self.assertEqual(record.exc_text, "failed: [redacted-token]")
        self.assertEqual(record.stack_info, "room:[redacted]")

    def test_dictconfig_loads_privacy_filter_on_both_streams(self) -> None:
        # Mirror the default template; enable access INFO here to exercise stdout as well as stderr.
        config = """
log:
  setup:
    version: 1
    formatters:
      normal:
        format: "%(asctime)s [%(process)d] %(levelname)-5s %(name)s %(message)s"
    filters:
      privacy:
        "()": "mindroom_privacy.PrivacyScrubFilter"
    handlers:
      stderr:
        class: "logging.StreamHandler"
        formatter: "normal"
        stream: "ext://sys.stderr"
        filters: ["privacy"]
      stdout:
        class: "logging.StreamHandler"
        formatter: "normal"
        stream: "ext://sys.stdout"
        filters: ["privacy"]
    loggers:
      sygnal.access:
        propagate: false
        handlers: ["stdout"]
        level: "INFO"
      sygnal:
        propagate: false
        handlers: ["stderr"]
    root:
      handlers: ["stderr"]
      level: "ERROR"
    disable_existing_loggers: false
  access:
    x_forwarded_for: false
"""
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import logging.config, sys, yaml\n"
                "logging.config.dictConfig(yaml.safe_load(sys.stdin)['log']['setup'])\n"
                "logging.getLogger('sygnal.access').info('request from 192.0.2.5')\n"
                "logging.getLogger('sygnal.apnspushkin').error('APNs-ID:synthetic-token')\n",
            ],
            input=config,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("sygnal.access request from [redacted-ip]", result.stdout)
        self.assertIn("sygnal.apnspushkin APNs-ID:[redacted]", result.stderr)
        self.assertNotIn("192.0.2.5", result.stdout)
        self.assertNotIn("synthetic-token", result.stderr)

    def test_twisted_critical_logs_only_once_through_the_filter(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                """
import logging.config
from twisted.logger import Logger
from twisted.python.log import PythonLoggingObserver

config = {
    "version": 1,
    "filters": {"privacy": {"()": "mindroom_privacy.PrivacyScrubFilter"}},
    "handlers": {"stderr": {"class": "logging.StreamHandler", "filters": ["privacy"]}},
    "root": {"level": "WARNING", "handlers": ["stderr"]},
    "disable_existing_loggers": False,
}
logging.config.dictConfig(config)
PythonLoggingObserver().start()
# A second filter initialization must not try to start Twisted logging again.
logging.config.dictConfig(config)
Logger().critical("review marker from 192.0.2.4")
""",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr.splitlines(), ["review marker from [redacted-ip]"])


class ActiveDevicesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 0.0
        self.registry = CollectorRegistry()
        self.tracker = _ActiveDeviceTracker(clock=lambda: self.now, max_entries=2)
        self.registry.register(_ActiveDeviceCollector(self.tracker))

    def _counts(self, platform: str) -> tuple[float | None, float | None]:
        # Use a single scrape to read both windows.
        samples = {
            tuple(sample.labels.values()): sample.value
            for family in self.registry.collect()
            for sample in family.samples
        }
        return samples.get((platform, "24h")), samples.get((platform, "7d"))

    def test_scrape_decays_when_idle_and_deduplicates_per_platform(self) -> None:
        self.assertEqual(self._counts("ios"), (0, 0))
        self.assertEqual(self._counts("android"), (0, 0))
        self.tracker._record("ios", _B64_TOKEN)
        self.tracker._record("android", _B64_TOKEN)
        self.now = _DAY
        self.assertEqual(self._counts("ios"), (1, 1))
        self.tracker._record("ios", _B64_TOKEN)
        self.now += 1
        self.assertEqual(self._counts("ios"), (1, 1))
        self.assertEqual(self._counts("android"), (0, 1))
        self.now = 7 * _DAY
        self.assertEqual(self._counts("android"), (0, 1))
        self.now += 1
        self.assertEqual(self._counts("android"), (0, 0))
        self.assertEqual(self._counts("ios"), (0, 1))
        self.now = 8 * _DAY + 1
        self.assertEqual(self._counts("ios"), (0, 0))

    def test_record_prunes_old_entries_without_waiting_for_scrape(self) -> None:
        self.tracker._record("ios", "expired-fixture")
        self.now = 7 * _DAY + 1
        self.tracker._record("ios", "fresh-fixture")
        self.assertEqual(list(self.tracker._devices["ios"].values()), [self.now])

    def test_cap_evicts_least_recently_updated_device(self) -> None:
        for self.now, token in enumerate(("fixture-a", "fixture-b", "fixture-a", "fixture-c")):
            self.tracker._record("ios", token)
        self.assertEqual(self._counts("ios"), (2, 2))
        self.now = _DAY + 1.5
        self.assertEqual(self._counts("ios"), (2, 2))

    def test_record_push_publishes_only_aggregate_values(self) -> None:
        counter = Counter("mindroom_sygnal_pushes_total", "Test pushes", ["platform", "kind"], registry=self.registry)
        with (
            patch("mindroom_privacy._PUSHES", counter),
            patch("mindroom_privacy._ACTIVE_DEVICES", self.tracker),
        ):
            record_push("ios", _B64_TOKEN, "event")
            record_push("ios", _B64_TOKEN, "event")
            record_push(_FCM_TOKEN, _B64_TOKEN, "event")
            record_push("ios", _B64_TOKEN, _FCM_TOKEN)
            for invalid in ("", None, "\ud800"):
                record_push("android", invalid, "badge")
        self.assertEqual(self._counts("ios"), (1, 1))
        self.assertEqual(self._counts("android"), (0, 0))
        scrape = generate_latest(self.registry).decode()
        self.assertIn('mindroom_sygnal_pushes_total{kind="event",platform="ios"} 2.0', scrape)
        self.assertIn('mindroom_sygnal_pushes_total{kind="badge",platform="android"} 3.0', scrape)
        self.assertIn('mindroom_sygnal_active_devices{platform="ios",window="24h"} 1.0', scrape)
        self.assertNotIn(_B64_TOKEN, scrape)
        self.assertNotIn(_FCM_TOKEN, scrape)
