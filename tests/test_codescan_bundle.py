"""离线包单测：清单、排除、可复现、篡改与不安全成员。"""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import bundle


def manifest_for(files: dict[str, bytes], **extra) -> dict:
    entries = [
        {
            "path": name,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        for name, data in sorted(files.items())
    ]
    payload = {
        "tool": bundle.TOOL,
        "format": bundle.FORMAT,
        "created_at": "2026-11-30T12:00:00Z",
        "root": "src",
        "commit": "abc123",
        "dirty": False,
        "count": len(entries),
        "files": entries,
    }
    payload.update(extra)
    return payload


def write_tar(path: Path, members: dict[str, bytes], links=()) -> None:
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tar.addfile(info)


def read_members(path: Path) -> dict[str, bytes]:
    with tarfile.open(path, "r:*") as tar:
        return {
            member.name: tar.extractfile(member).read()
            for member in tar.getmembers()
            if member.isfile()
        }


class ModelBundleTest(unittest.TestCase):
    """模型权重包：不压缩、流式哈希、与代码包共用 verify。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.models = base / "models"
        self.models.mkdir()
        self.out_dir = base / "out"
        self.out_dir.mkdir()
        self.weight = self.models / "qwen2.5-coder-1.5b-q4.gguf"
        self.weight.write_bytes(b"GGUF" + bytes(range(256)) * 16)

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, models=None, name="models.tar", **kwargs):
        out = self.out_dir / name
        summary = bundle.build_models(models or [self.weight], out, **kwargs)
        return out, summary

    def test_round_trip(self):
        out, summary = self.build(created_at="2026-11-30T12:00:00Z")

        result = bundle.verify(out)

        self.assertEqual(summary["count"], 1)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["kind"], "models")
        self.assertEqual(out.stat().st_mode & 0o777, 0o640)
        members = read_members(out)
        self.assertEqual(sorted(members), ["MANIFEST.json", "models/qwen2.5-coder-1.5b-q4.gguf"])
        manifest = json.loads(members["MANIFEST.json"])
        self.assertEqual(manifest["kind"], "models")
        entry = manifest["files"][0]
        self.assertEqual(entry["path"], "models/qwen2.5-coder-1.5b-q4.gguf")
        self.assertEqual(
            entry["sha256"],
            hashlib.sha256(self.weight.read_bytes()).hexdigest(),
        )

    def test_is_reproducible_with_fixed_timestamp(self):
        first, _ = self.build(name="a.tar", created_at="2026-11-30T12:00:00Z")
        second, _ = self.build(name="b.tar", created_at="2026-11-30T12:00:00Z")

        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_multiple_models(self):
        extra = self.models / "embedding.gguf"
        extra.write_bytes(b"GGUF-embed")

        out, summary = self.build([self.weight, extra])

        self.assertEqual(summary["count"], 2)
        self.assertEqual(bundle.verify(out)["count"], 2)

    def test_duplicate_names_are_refused(self):
        other_dir = self.models / "v2"
        other_dir.mkdir()
        duplicate = other_dir / self.weight.name
        duplicate.write_bytes(b"other")

        with self.assertRaisesRegex(bundle.BundleError, "重复"):
            self.build([self.weight, duplicate])

    def test_missing_or_empty_model_is_refused(self):
        with self.assertRaisesRegex(bundle.BundleError, "不存在"):
            self.build([self.models / "missing.gguf"])

        empty = self.models / "empty.gguf"
        empty.write_bytes(b"")
        with self.assertRaisesRegex(bundle.BundleError, "为空"):
            self.build([empty])

    def test_symlink_is_refused(self):
        link = self.models / "link.gguf"
        try:
            link.symlink_to(self.weight)
        except OSError:
            self.skipTest("当前平台不支持创建符号链接")
        with self.assertRaisesRegex(bundle.BundleError, "符号链接"):
            self.build([link])

    def test_refuses_to_overwrite_the_model(self):
        with self.assertRaisesRegex(bundle.BundleError, "覆盖"):
            bundle.build_models([self.weight], self.weight)

    def test_verify_detects_tampered_weight(self):
        out, _ = self.build()
        members = read_members(out)
        name = "models/qwen2.5-coder-1.5b-q4.gguf"
        members[name] = b"GGUF" + bytes(range(256)) * 16
        members[name] = members[name][:-1] + b"\x00"  # 长度不变，只改一个字节
        write_tar(out, members)

        with self.assertRaisesRegex(bundle.BundleError, "校验失败"):
            bundle.verify(out)

    def test_verify_detects_missing_weight(self):
        out, _ = self.build()
        members = read_members(out)
        members.pop("models/qwen2.5-coder-1.5b-q4.gguf")
        write_tar(out, members)

        with self.assertRaisesRegex(bundle.BundleError, "缺少"):
            bundle.verify(out)

    def test_model_size_limit(self):
        with mock.patch.object(bundle, "MAX_MODEL_FILE_BYTES", 10):
            with self.assertRaisesRegex(bundle.BundleError, "过大"):
                self.build()

    def test_growth_between_stat_and_read_is_refused(self):
        real = bundle._open_model

        def short_stat(path, name):
            fd, size = real(path, name)
            return fd, size - 1

        with mock.patch.object(bundle, "_open_model", side_effect=short_stat):
            with self.assertRaisesRegex(bundle.BundleError, "变大"):
                self.build()

    def test_output_name_collision_does_not_destroy_a_model(self):
        # 旧实现用 <out>.tmp 当临时文件并 O_TRUNC，正好撞上同名权重时会被清空
        model = self.out_dir / "secai-models.tar.tmp"
        model.write_bytes(b"GGUF-temp-name")
        out = self.out_dir / "secai-models.tar"

        bundle.build_models([model], out)

        self.assertTrue(model.exists())
        self.assertEqual(model.read_bytes(), b"GGUF-temp-name")
        self.assertEqual(bundle.verify(out)["count"], 1)

    def test_backslash_in_name_is_refused(self):
        weird = self.models / "evil\\name.gguf"
        weird.write_bytes(b"x")

        with self.assertRaisesRegex(bundle.BundleError, "不合法"):
            self.build([weird])

    def test_file_count_limit(self):
        extra = self.models / "second.gguf"
        extra.write_bytes(b"GGUF-2")
        with mock.patch.object(bundle, "MAX_FILES", 1):
            with self.assertRaisesRegex(bundle.BundleError, "上限"):
                self.build([self.weight, extra])

    def test_verify_uses_kind_specific_limits(self):
        model_out, _ = self.build()

        # kind=models 走模型上限，不受代码包的 100 MB 上限影响
        with mock.patch.object(bundle, "MAX_FILE_BYTES", 10):
            self.assertEqual(bundle.verify(model_out)["count"], 1)
        with mock.patch.object(bundle, "MAX_MODEL_FILE_BYTES", 10):
            with self.assertRaisesRegex(bundle.BundleError, "过大"):
                bundle.verify(model_out)

        # 代码包仍按代码上限收紧
        source = self.out_dir / "src"
        source.mkdir()
        (source / "app.py").write_text("x" * 100, encoding="utf-8")
        code_out = self.out_dir / "code.tar.gz"
        bundle.build(source, code_out)
        with mock.patch.object(bundle, "MAX_FILE_BYTES", 10):
            with self.assertRaisesRegex(bundle.BundleError, "过大"):
                bundle.verify(code_out)

    def test_verify_rejects_files_outside_models_dir(self):
        out = self.out_dir / "evil.tar"
        files = {"bin/evil": b"x"}
        payload = manifest_for(files, kind="models")
        write_tar(out, {**files, "MANIFEST.json": json.dumps(payload).encode()})

        with self.assertRaisesRegex(bundle.BundleError, "只允许"):
            bundle.verify(out)

    def test_verify_rejects_empty_model_bundle(self):
        out = self.out_dir / "empty.tar"
        payload = manifest_for({}, kind="models")
        write_tar(out, {"MANIFEST.json": json.dumps(payload).encode()})

        with self.assertRaisesRegex(bundle.BundleError, "不能为空"):
            bundle.verify(out)

    def test_code_bundle_is_still_kind_code(self):
        source = self.out_dir / "src"
        source.mkdir()
        (source / "app.py").write_text("x = 1\n", encoding="utf-8")
        out = self.out_dir / "code.tar.gz"
        bundle.build(source, out)

        self.assertEqual(bundle.verify(out)["kind"], "code")

    def test_main_exit_codes(self):
        out = self.out_dir / "cli.tar"

        self.assertEqual(
            bundle.main(
                ["model", "build", "--model", str(self.weight), "--out", str(out)]
            ),
            0,
        )
        self.assertEqual(bundle.main(["verify", str(out)]), 0)
        self.assertEqual(bundle.main(["model", "build", "--out", str(out)]), 2)


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.source = base / "src"
        self.source.mkdir()
        self.out_dir = base / "out"
        self.out_dir.mkdir()
        (self.source / "app.py").write_text("print('hi')\n", encoding="utf-8")
        (self.source / "pkg").mkdir()
        (self.source / "pkg" / "mod.py").write_text("X = 1\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, name="bundle.tar.gz", **kwargs):
        out = self.out_dir / name
        summary = bundle.build(self.source, out, **kwargs)
        return out, summary

    def test_build_and_verify_round_trip(self):
        out, summary = self.build(created_at="2026-11-30T12:00:00Z")

        result = bundle.verify(out)

        self.assertEqual(summary["count"], 2)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["commit"], "")
        self.assertEqual(out.stat().st_mode & 0o777, 0o640)
        members = read_members(out)
        self.assertEqual(sorted(members), ["MANIFEST.json", "app.py", "pkg/mod.py"])
        manifest = json.loads(members["MANIFEST.json"])
        self.assertEqual(manifest["tool"], bundle.TOOL)
        self.assertEqual(
            manifest["files"][0]["sha256"],
            hashlib.sha256(members[manifest["files"][0]["path"]]).hexdigest(),
        )

    def test_excludes_runtime_and_build_dirs(self):
        for relative in (
            "data/tmp/scratch.py",
            "data/chroma/index.bin",
            "dist/old.tar.gz",
            "__pycache__/x.pyc",
            "debug.log",
        ):
            path = self.source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x", encoding="utf-8")

        _, summary = self.build()

        self.assertEqual(summary["count"], 2)

    def test_refuses_secret_files(self):
        for name in (".env", "prod.env", "server.key", "id_rsa", "secrets.txt", ".npmrc"):
            path = self.source / name
            path.write_text("secret", encoding="utf-8")
            with self.subTest(name=name):
                with self.assertRaises(bundle.BundleError):
                    self.build()
            path.unlink()

    def test_env_example_is_allowed(self):
        for name in (".env.example", "secai.env.example"):
            (self.source / name).write_text("APP_PORT=7860\n", encoding="utf-8")

        _, summary = self.build()

        self.assertEqual(summary["count"], 4)

    def test_git_failure_is_not_treated_as_clean(self):
        (self.source / ".git").write_text("gitdir: /nonexistent\n", encoding="utf-8")

        with self.assertRaisesRegex(bundle.BundleError, "git"):
            self.build()

    def test_build_is_reproducible_with_fixed_timestamp(self):
        first, _ = self.build("a.tar.gz", created_at="2026-11-30T12:00:00Z")
        second, _ = self.build("b.tar.gz", created_at="2026-11-30T12:00:00Z")

        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_refuses_dirty_worktree_unless_allowed(self):
        with mock.patch.object(bundle, "_git_state", return_value=("abc", True)):
            with self.assertRaises(bundle.BundleError):
                self.build()
            out, summary = self.build("dirty.tar.gz", allow_dirty=True)

        self.assertTrue(summary["dirty"])
        self.assertEqual(bundle.verify(out)["count"], 2)

    def test_verify_detects_tampered_file(self):
        out, _ = self.build()
        members = read_members(out)
        # 长度不变，确保走哈希比对而不是先被大小检查拦下。
        members["app.py"] = b"print('HA')\n"
        self.assertEqual(len(members["app.py"]), len(b"print('hi')\n"))
        write_tar(out, members)

        with self.assertRaisesRegex(bundle.BundleError, "校验失败"):
            bundle.verify(out)

    def test_verify_rejects_truncated_archive(self):
        out, _ = self.build()
        payload = out.read_bytes()
        out.write_bytes(payload[: len(payload) // 2])

        with self.assertRaises(bundle.BundleError):
            bundle.verify(out)

    def test_build_enforces_limits(self):
        (self.source / "big.py").write_text("x" * 101, encoding="utf-8")

        with mock.patch.object(bundle, "MAX_FILE_BYTES", 100):
            with self.assertRaisesRegex(bundle.BundleError, "过大"):
                self.build()

    def test_verify_detects_extra_file(self):
        out, _ = self.build()
        members = read_members(out)
        members["extra.py"] = b"x"
        write_tar(out, members)

        with self.assertRaisesRegex(bundle.BundleError, "多余"):
            bundle.verify(out)

    def test_verify_detects_missing_file(self):
        out, _ = self.build()
        members = read_members(out)
        members.pop("pkg/mod.py")
        write_tar(out, members)

        with self.assertRaisesRegex(bundle.BundleError, "缺少"):
            bundle.verify(out)

    def test_verify_rejects_path_traversal(self):
        out = self.out_dir / "evil.tar.gz"
        files = {"../evil.py": b"x"}
        write_tar(out, {**files, "MANIFEST.json": json.dumps(manifest_for(files)).encode()})

        with self.assertRaisesRegex(bundle.BundleError, "不安全"):
            bundle.verify(out)

    def test_verify_rejects_symlink_member(self):
        out = self.out_dir / "link.tar.gz"
        write_tar(
            out,
            {"MANIFEST.json": json.dumps(manifest_for({})).encode()},
            links=(("link", "/etc/passwd"),),
        )

        with self.assertRaisesRegex(bundle.BundleError, "普通文件"):
            bundle.verify(out)

    def test_verify_rejects_oversized_entry(self):
        out = self.out_dir / "bomb.tar.gz"
        files = {"a.py": b"x"}
        payload = manifest_for(files)
        payload["files"][0]["size"] = bundle.MAX_FILE_BYTES + 1
        write_tar(out, {**files, "MANIFEST.json": json.dumps(payload).encode()})

        with self.assertRaisesRegex(bundle.BundleError, "过大"):
            bundle.verify(out)

    def test_verify_rejects_size_mismatch_before_hashing(self):
        out = self.out_dir / "size.tar.gz"
        files = {"a.py": b"x"}
        payload = manifest_for(files)
        payload["files"][0]["size"] = 999
        write_tar(out, {**files, "MANIFEST.json": json.dumps(payload).encode()})

        with self.assertRaisesRegex(bundle.BundleError, "大小"):
            bundle.verify(out)

    def test_build_refuses_source_manifest_and_symlink(self):
        (self.source / bundle.MANIFEST_NAME).write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(bundle.BundleError, "MANIFEST"):
            self.build()
        (self.source / bundle.MANIFEST_NAME).unlink()

        try:
            (self.source / "link.py").symlink_to(self.source / "app.py")
        except OSError:
            self.skipTest("当前平台不支持创建符号链接")
        with self.assertRaisesRegex(bundle.BundleError, "符号链接"):
            self.build()

    def test_verify_rejects_wrong_tool_or_format(self):
        out = self.out_dir / "wrong.tar.gz"
        payload = manifest_for({})
        payload["tool"] = "other"
        write_tar(out, {"MANIFEST.json": json.dumps(payload).encode()})

        with self.assertRaises(bundle.BundleError):
            bundle.verify(out)

    def test_main_exit_codes(self):
        out, _ = self.build()

        self.assertEqual(bundle.main(["verify", str(out)]), 0)
        self.assertEqual(bundle.main(["verify", str(self.out_dir / "missing.tar.gz")]), 1)
        self.assertEqual(
            bundle.main(
                ["build", "--source", str(self.source), "--out", str(self.out_dir / "x.tar.gz")]
            ),
            0,
        )


if __name__ == "__main__":
    unittest.main()
