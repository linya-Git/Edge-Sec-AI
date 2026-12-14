"""日志尾随器单测：追加、半行、截断、轮转、攒批。"""
import os
import tempfile
import time
import unittest
from pathlib import Path

from engine.ingest.tailer import LogFollower


class _Clock:
    """可控时钟：读一次推进固定步长，便于测攒批的定时分支。"""

    def __init__(self, step=10.0):
        self.t = 0.0
        self.step = step

    def __call__(self):
        self.t += self.step
        return self.t


class TailerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "app.log"
        self.path.write_text("", encoding="utf-8")

    def _new_follower(self, *args, **kwargs):
        """创建 follower 并登记用例结束时关闭，避免 ResourceWarning。"""
        follower = LogFollower(*args, **kwargs)
        self.addCleanup(follower.close)
        return follower

    def _collect(self, follower, *, max_batches, clock=None, polls=2):
        """跑一轮 follow 并收集吐出的批。

        不在每次调用后 close：惰性打开的句柄要保持跨多次读取，
        否则重开会 seek 到当前末尾、读不到后续追加的内容。
        整个用例结束时由 addCleanup 统一关闭。
        """
        batches = []
        kwargs = {"max_batches": max_batches, "sleep": lambda s: None, "max_polls": polls}
        if clock is not None:
            kwargs["clock"] = clock
        follower.follow(batches.append, **kwargs)
        return batches

    def test_reads_existing_from_start(self):
        self.path.write_text("a\nb\nc\n", encoding="utf-8")
        follower = self._new_follower(self.path, from_start=True)
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(batches, [["a", "b", "c"]])

    def test_from_end_skips_existing(self):
        self.path.write_text("old\n", encoding="utf-8")
        follower = self._new_follower(self.path)  # 默认从末尾
        # 惰性打开：先触发一次读取，把读取位置定位到当前末尾（old 之后）。
        self._collect(follower, max_batches=1)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("new1\nnew2\n")
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(batches, [["new1", "new2"]])

    def test_partial_line_buffered_until_complete(self):
        follower = self._new_follower(self.path, from_start=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("half")  # 无换行
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(batches, [])  # 半行暂不出

        with open(self.path, "a", encoding="utf-8") as f:
            f.write("line\n")  # 补齐
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(batches, [["halfline"]])

    def test_truncate_rereads_from_start(self):
        follower = self._new_follower(self.path, from_start=True)
        self.path.write_text("first batch\n", encoding="utf-8")
        self._collect(follower, max_batches=1)
        # 真实 copytruncate：先把文件截到 0，再写入新内容（两步，非原子）。
        # 单步 write_text 直接写成更长内容无法与正常增长区分，故分两步。
        self.path.write_text("", encoding="utf-8")  # 截断到 0
        self._collect(follower, max_batches=1)       # 消费截断，更新 _last_size
        self.path.write_text("after truncate\n", encoding="utf-8")
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(batches, [["after truncate"]])

    def test_rotation_switches_file(self):
        follower = self._new_follower(self.path, from_start=True)
        self.path.write_text("before rotate\n", encoding="utf-8")
        self._collect(follower, max_batches=1)
        # 模拟轮转：改名旧文件，新建同名文件
        rotated = self.path.with_suffix(".log.1")
        os.rename(self.path, rotated)
        self.path.write_text("after rotate\n", encoding="utf-8")
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(batches, [["after rotate"]])

    def test_batch_lines_threshold(self):
        follower = self._new_follower(self.path, from_start=True, batch_lines=2)
        self.path.write_text("l1\nl2\nl3\n", encoding="utf-8")
        batches = self._collect(follower, max_batches=2)
        # 攒满 2 行即吐批
        self.assertEqual(batches[0], ["l1", "l2"])

    def test_batch_seconds_threshold(self):
        # 时钟每次读 +10s，batch_seconds=3 → 有一条就该定时吐批
        follower = self._new_follower(self.path, from_start=True, batch_seconds=3.0)
        self.path.write_text("timed\n", encoding="utf-8")
        batches = self._collect(follower, max_batches=1, clock=_Clock())
        self.assertEqual(batches, [["timed"]])

    def test_blank_lines_skipped(self):
        follower = self._new_follower(self.path, from_start=True)
        self.path.write_text("\n\nreal\n\n", encoding="utf-8")
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(batches, [["real"]])

    def test_missing_file_waits(self):
        missing = Path(self.tmp.name) / "nope.log"
        follower = LogFollower(missing)
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(batches, [])

    def test_large_poll_preserves_all_complete_lines(self):
        follower = self._new_follower(self.path, from_start=True)
        self.path.write_text("".join(f"event-{i:05d}\n" for i in range(10000)), encoding="utf-8")
        lines = follower._read_once()
        self.assertEqual(len(lines), 10000)
        self.assertEqual(lines[0], "event-00000")
        self.assertEqual(lines[-1], "event-09999")

    def test_rotation_gap_waits_then_reads_new_file(self):
        follower = self._new_follower(self.path, from_start=True)
        self.path.write_text("old\n", encoding="utf-8")
        self.assertEqual(follower._read_once(), ["old"])
        os.rename(self.path, self.path.with_suffix(".old"))
        self.assertEqual(follower._read_once(), [])
        self.path.write_text("new\n", encoding="utf-8")
        self.assertEqual(follower._read_once(), ["new"])

    def test_overlong_partial_continuation_does_not_become_new_alert(self):
        follower = self._new_follower(self.path, from_start=True)
        self.path.write_text("x" * (64 * 1024 + 5), encoding="utf-8")
        self.assertEqual(follower._read_once(), ["x" * (64 * 1024)])
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write("still same line\nnext\n")
        self.assertEqual(follower._read_once(), ["next"])

    def test_overlong_line_truncated(self):
        follower = self._new_follower(self.path, from_start=True)
        huge = "x" * (64 * 1024 + 100)
        self.path.write_text(huge + "\n", encoding="utf-8")
        batches = self._collect(follower, max_batches=1)
        self.assertEqual(len(batches[0][0]), 64 * 1024)


if __name__ == "__main__":
    unittest.main()
