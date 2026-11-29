import unittest

from scripts.aggregate import recovery, summarize


def stamp(ms, clock="monotonic", error=0):
    return dict(ns=ms * 1_000_000, clock=clock, uncertainty_ns=error)


class RecoveryTest(unittest.TestCase):
    def test_release_to_latest_delivery_uses_certified_correct_readers(self):
        def node(i, timestamp, local):
            return dict(
                node_id=i, delivery=stamp(timestamp), delivered=True, byzantine=False,
                is_reader=False, variant="cbrb-h", recon_done_at_ns=local * 1_000_000,
                cert_adopted_at_ns=0, bytes_sent=10,
            )

        report = dict(
            n=4, t=1, c=0, message_len=32, readers=[1, 2, 3], byzantine=[3],
            release=stamp(100), observation_ms=50,
            nodes={str(i): row for i, row in enumerate([
                node(0, 175, 25), node(1, 115, 10), node(2, 140, 5), node(3, 180, 25),
            ])},
        )
        result = summarize(report)
        self.assertEqual(result["recovery_latency_ms"], 40)
        self.assertEqual(result["max_local_adoption_to_delivery_ms"], 10)
        del report["nodes"]["2"]
        self.assertEqual(summarize(report)["recovery_status"], "incomplete")

    def test_no_recovery_latency_without_comparable_in_window_timestamps(self):
        reader = {1: dict(delivered=True, delivery=stamp(120))}
        report = dict(release=stamp(100), observation_ms=20)
        self.assertEqual(recovery(report, {1}, reader)["recovery_status"], "complete")
        cases = [
            (dict(release=None, observation_ms=20), "incomplete"),
            (dict(release=stamp(100), observation_ms=19), "incomplete"),
            (dict(release=stamp(100, "utc"), observation_ms=20), "clock_invalid"),
            ({}, "legacy_missing_timestamps"),
        ]
        for data, expected in cases:
            with self.subTest(expected=expected):
                result = recovery(data, {1}, reader)
                self.assertEqual(result["recovery_status"], expected)
                self.assertIsNone(result["recovery_latency_ms"])

    def test_utc_uncertainty_includes_controller_and_readers(self):
        reader = {1: dict(delivered=True, delivery=stamp(120, "utc", 500_000))}
        report = dict(release=stamp(100, "utc", 200_000), observation_ms=21)
        self.assertEqual(recovery(report, {1}, reader)["recovery_uncertainty_ms"], 0.7)
        report["observation_ms"] = 20
        self.assertEqual(recovery(report, {1}, reader)["recovery_status"], "window_uncertain")
        reader[1]["delivery"]["uncertainty_ns"] = None
        self.assertEqual(recovery(report, {1}, reader)["recovery_status"], "clock_invalid")


if __name__ == "__main__":
    unittest.main()
