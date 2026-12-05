from __future__ import annotations

import unittest

from analysis.schema import (
    SCHEMA_VERSION,
    EventType,
    OutputSizeBucket,
    SchemaError,
    assert_valid_event,
    bucket_for,
    validate_event,
    validate_sequence,
)


def make_event(**overrides):
    event = {
        "schema_version": SCHEMA_VERSION,
        "run_id": "run-1",
        "session_id": "s0001",
        "task_id": None,
        "window_id": None,
        "event_id": "e000001",
        "seq": 1,
        "event_type": EventType.SESSION_OPEN.value,
        "t_rel_ms": 0,
        "output_bytes": None,
        "output_size_bucket": None,
        "prompt_seen": None,
        "socket_closed": None,
        "output_started": None,
        "output_ended": None,
        "error_class": None,
    }
    event.update(overrides)
    return event


class SchemaTests(unittest.TestCase):
    def test_valid_event(self):
        self.assertEqual(validate_event(make_event()), [])

    def test_unknown_field_rejected(self):
        errors = validate_event(make_event(note="hello"))
        self.assertTrue(any("unknown field" in e for e in errors), errors)

    def test_forbidden_field_rejected(self):
        errors = validate_event(make_event(command="whoami"))
        self.assertTrue(any("forbidden" in e for e in errors), errors)

    def test_wrong_schema_version_rejected(self):
        errors = validate_event(make_event(schema_version="ers.outcome.input.v0"))
        self.assertTrue(any("schema_version" in e for e in errors), errors)

    def test_bool_is_not_an_integer(self):
        errors = validate_event(make_event(seq=True))
        self.assertTrue(any("seq" in e for e in errors), errors)

    def test_bucket_mapping(self):
        self.assertEqual(bucket_for(0), OutputSizeBucket.ZERO)
        self.assertEqual(bucket_for(1), OutputSizeBucket.TINY)
        self.assertEqual(bucket_for(16), OutputSizeBucket.SMALL)
        self.assertEqual(bucket_for(65), OutputSizeBucket.MEDIUM)
        self.assertEqual(bucket_for(257), OutputSizeBucket.LARGE)
        self.assertEqual(bucket_for(1025), OutputSizeBucket.XLARGE)

    def test_bucket_must_match_bytes(self):
        errors = validate_event(
            make_event(
                event_type=EventType.OUTPUT_RECEIVED.value,
                output_bytes=24,
                output_size_bucket=OutputSizeBucket.ZERO.value,
            )
        )
        self.assertTrue(any("does not match" in e for e in errors), errors)

    def test_identifiers_are_bounded(self):
        errors = validate_event(make_event(session_id="a" * 65))
        self.assertTrue(any("session_id" in e for e in errors), errors)

    def test_assert_valid_event_raises(self):
        with self.assertRaises(SchemaError):
            assert_valid_event(make_event(event_type="NOT_A_TYPE"))

    def test_sequence_detects_duplicate_ids(self):
        events = [make_event(), make_event(seq=2)]
        errors = validate_sequence(events)
        self.assertTrue(any("duplicate event_id" in e for e in errors), errors)

    def test_sequence_detects_unclosed_task(self):
        events = [
            make_event(),
            make_event(
                event_id="e000002",
                seq=2,
                event_type=EventType.TASK_START.value,
                task_id="t0001",
                window_id="t0001",
            ),
            make_event(
                event_id="e000003",
                seq=3,
                event_type=EventType.SESSION_CLOSE.value,
                socket_closed=True,
            ),
        ]
        errors = validate_sequence(events)
        self.assertTrue(any("still open" in e for e in errors), errors)

    def test_sequence_accepts_well_formed_task(self):
        events = [
            make_event(),
            make_event(
                event_id="e000002",
                seq=2,
                event_type=EventType.TASK_START.value,
                task_id="t0001",
                window_id="t0001",
            ),
            make_event(
                event_id="e000003",
                seq=3,
                event_type=EventType.TASK_END.value,
                task_id="t0001",
                window_id="t0001",
            ),
            make_event(
                event_id="e000004",
                seq=4,
                event_type=EventType.SESSION_CLOSE.value,
                socket_closed=True,
            ),
        ]
        self.assertEqual(validate_sequence(events), [])


if __name__ == "__main__":
    unittest.main()
