"""Security-Gym 特征抽取单测：去泄漏、字段解析、拼接顺序。

核心义务：
1. 内嵌时间戳必须被剥掉，且换一个内嵌时间戳不改变任何特征（防标签泄漏）；
2. action/comm/path/flags/uid/exit/dst 解析正确；
3. hybrid = text + ebpf，顺序固定。
"""
from __future__ import annotations

import unittest

from bench.real.gym_features import (
    EBPF_NAMES,
    TEXT_NAMES,
    ebpf_vector,
    feature_names,
    parse_ebpf,
    strip_embedded_ts,
    text_vector,
    vector,
)

RAW_A = "2026-03-01T22:46:20.174445Z open pid=1689 comm=sshd path=/lib/x86_64-linux-gnu/libcrypt.so.1 flags=O_RDONLY"
RAW_B = "2026-03-21T06:48:03.755523Z open pid=1045 comm=sshd path=/lib/x86_64-linux-gnu/libcrypt.so.1 flags=O_RDONLY"


def row(raw, source="ebpf_file"):
    return {"raw_line": raw, "source": source, "timestamp": "2012-12-30T20:00:00-05:00"}


class StripTest(unittest.TestCase):
    def test_strip_leading_ts(self):
        self.assertEqual(strip_embedded_ts(RAW_A), RAW_A.split(" ", 1)[1])
        self.assertEqual(strip_embedded_ts("plain text"), "plain text")
        self.assertEqual(strip_embedded_ts(""), "")


class LeakageTest(unittest.TestCase):
    def test_embedded_ts_does_not_change_features(self):
        a, b = row(RAW_A), row(RAW_B)
        self.assertEqual(ebpf_vector(a), ebpf_vector(b))
        self.assertEqual(text_vector(a), text_vector(b))
        self.assertEqual(vector(a), vector(b))

    def test_pid_does_not_change_features(self):
        x = RAW_A.replace("pid=1689", "pid=9999")
        self.assertEqual(ebpf_vector(row(RAW_A)), ebpf_vector(row(x)))


class ParseTest(unittest.TestCase):
    def test_open_with_path(self):
        action, kv = parse_ebpf(RAW_A)
        self.assertEqual(action, "open")
        self.assertEqual(kv["comm"], "sshd")
        self.assertEqual(kv["path"], "/lib/x86_64-linux-gnu/libcrypt.so.1")
        self.assertEqual(kv["flags"], "O_RDONLY")

    def test_exit_has_code_no_comm(self):
        action, kv = parse_ebpf("2026-03-01T22:46:22Z exit pid=1690 code=255")
        self.assertEqual(action, "exit")
        self.assertEqual(kv["code"], "255")
        self.assertNotIn("comm", kv)

    def test_unknown_action_is_other(self):
        action, _ = parse_ebpf("2026-03-01T22:46:22Z mount pid=1")
        self.assertEqual(action, "other")
        self.assertEqual(parse_ebpf("")[0], "other")

    def test_connect_dst(self):
        action, kv = parse_ebpf("2026-03-01T22:46:22Z connect pid=7 uid=998 comm=ntpd dst=10.1.2.3:123")
        self.assertEqual(action, "connect")
        self.assertEqual(kv["dst"], "10.1.2.3:123")


def _at(vec, names, name):
    return vec[names.index(name)]


class FeatureValueTest(unittest.TestCase):
    def test_file_sshd_path_fields(self):
        v = ebpf_vector(row(RAW_A))
        self.assertEqual(_at(v, EBPF_NAMES, "src_file"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "comm_sshd"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "path_lib"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "path_so"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "flags_rdonly"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "flags_writeish"), 0.0)

    def test_execve_root_and_args(self):
        raw = "2026-03-01T22:46:37Z execve pid=1691 ppid=416 uid=0 comm=sshd parent_comm=sshd args=/usr/sbin/sshd"
        v = ebpf_vector(row(raw, "ebpf_process"))
        self.assertEqual(_at(v, EBPF_NAMES, "act_execve"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "uid_root"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "args_sshd"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "pcomm_sshd"), 1.0)

    def test_network_dst_flags(self):
        raw = "2026-03-01T22:46:22Z connect pid=7 uid=998 comm=ntpd dst=10.1.2.3:123"
        v = ebpf_vector(row(raw, "ebpf_network"))
        self.assertEqual(_at(v, EBPF_NAMES, "src_network"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "dst_present"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "dst_port_low"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "dst_private"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "dst_port_22"), 0.0)

    def test_shadow_path(self):
        raw = "2026-03-01T22:46:22Z open pid=1 comm=cat path=/etc/shadow flags=O_RDONLY"
        v = ebpf_vector(row(raw))
        self.assertEqual(_at(v, EBPF_NAMES, "path_passwd"), 1.0)


class BucketTest(unittest.TestCase):
    def test_sshd_session_comm_bucketed_separately(self):
        raw = "2026-03-01T22:46:20Z open pid=1 comm=sshd-session path=/lib/x.so flags=O_RDONLY"
        v = ebpf_vector(row(raw))
        self.assertEqual(_at(v, EBPF_NAMES, "comm_sshd_session"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "comm_sshd"), 0.0)

    def test_sshd_comm_stays_sshd(self):
        v = ebpf_vector(row(RAW_A))
        self.assertEqual(_at(v, EBPF_NAMES, "comm_sshd"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "comm_sshd_session"), 0.0)

    def test_parent_sshd_session_not_swallowed_by_sshd(self):
        raw = "2026-03-01T22:46:37Z execve pid=1 comm=cat parent_comm=sshd-session args=/bin/cat"
        v = ebpf_vector(row(raw, "ebpf_process"))
        self.assertEqual(_at(v, EBPF_NAMES, "pcomm_sshd-session"), 1.0)
        self.assertEqual(_at(v, EBPF_NAMES, "pcomm_sshd"), 0.0)


class ShapeTest(unittest.TestCase):
    def test_vector_length_and_concat(self):
        r = row(RAW_A)
        self.assertEqual(len(vector(r, "text")), len(TEXT_NAMES))
        self.assertEqual(len(vector(r, "ebpf")), len(EBPF_NAMES))
        self.assertEqual(vector(r, "hybrid"), vector(r, "text") + vector(r, "ebpf"))
        self.assertEqual(feature_names("hybrid"), TEXT_NAMES + EBPF_NAMES)
        with self.assertRaises(ValueError):
            vector(r, "nope")


if __name__ == "__main__":
    unittest.main()