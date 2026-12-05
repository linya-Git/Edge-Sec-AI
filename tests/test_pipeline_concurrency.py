"""批处理并发测试：顺序保持、仅 Ollama 并发、CPU 串行、去重统计。"""
import threading
import time
import unittest

from engine.adjudicate.adjudicator import Adjudication, RuleFirstAdjudicator
from engine.config import load
from engine.ingest.ingest import Alert, Deduper
from engine.pipeline import Pipeline


class _SlowBackend:
    name = "fake"

    def __init__(self, verdict="benign", latency_s=0.08):
        self.verdict = verdict
        self.latency_s = latency_s
        self.calls = 0
        self.max_parallel = 0
        self._lock = threading.Lock()
        self._active = 0

    def adjudicate(self, alert):
        with self._lock:
            self.calls += 1
            self._active += 1
            self.max_parallel = max(self.max_parallel, self._active)
        try:
            time.sleep(self.latency_s)
            return Adjudication(self.verdict, "low", "", "模型研判", self.name, 0)
        finally:
            with self._lock:
                self._active -= 1


import time


def _pipeline(backend, backend_name="fake"):
    from engine.detect.detector import Detector

    return Pipeline(
        detector=Detector(),
        adjudicator=RuleFirstAdjudicator(Detector(), backend),
        config=load({"MODEL_BACKEND": backend_name}),
    )


def _alerts(count, dedupeable=False, matching=False):
    base = "failed password attempt" if matching else "ordinary benign event"
    return [
        Alert(
            index,
            "sshd",
            "high",
            "",
            base if dedupeable else f"{base} {index}",
            "raw",
        )
        for index in range(count)
    ]


class ConcurrencyTest(unittest.TestCase):
    def test_ollama_concurrency_preserves_order(self):
        backend = _SlowBackend()
        pipeline = _pipeline(backend, "ollama")
        alerts = _alerts(6)
        events = pipeline.process_alerts(alerts)
        self.assertEqual([event.alert.index for event in events], [0, 1, 2, 3, 4, 5])
        self.assertEqual(backend.calls, 6)
        self.assertGreater(backend.max_parallel, 1)

    def test_cpu_backend_stays_serial(self):
        backend = _SlowBackend(latency_s=0.02)
        pipeline = _pipeline(backend, "cpu")
        # Use non-matching text so rules don't catch it and backend is called.
        events = pipeline.process_alerts(_alerts(4, matching=False))
        self.assertEqual(backend.max_parallel, 1)
        self.assertEqual([event.alert.index for event in events], [0, 1, 2, 3])

    def test_empty_batch(self):
        pipeline = _pipeline(_SlowBackend(), "ollama")
        self.assertEqual(pipeline.process_alerts([]), [])

    def test_process_deduped_reports_suppressed(self):
        backend = _SlowBackend()
        pipeline = _pipeline(backend, "ollama")
        deduper = Deduper(60)
        events, suppressed = pipeline.process_deduped(
            "failed password attempt\nfailed password attempt\nfailed password attempt",
            deduper,
        )
        self.assertEqual(suppressed, 2)
        self.assertEqual(len(events), 1)


if __name__ == "__main__":
    unittest.main()
