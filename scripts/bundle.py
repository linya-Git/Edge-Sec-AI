#!/usr/bin/env python3
"""离线升级包：把代码打成带 SHA-256 清单的 tar.gz，并在解压前校验。

包内只有源码文件与 `MANIFEST.json`：不含 `.env`、密钥、日志、缓存、虚拟环境
或运行时数据。清单记录每个文件的相对路径、大小与 SHA-256，以及构建时间、
提交号与工作区是否干净。`verify` 只读打开压缩包，不落盘解压；发现篡改、
缺失、多余文件、绝对路径、`..` 或链接成员时退出码为 1。

模型权重与代码包分离：`model build` 把 GGUF 等权重打成不压缩的 tar
（权重本身已压缩），清单同样含逐文件 SHA-256，包内路径为 `models/<文件名>`；
`verify` 按清单里的 `kind` 选择上限，代码包仍按 100 MB/文件、2 GB 总量收紧。

用法：
    python3 scripts/bundle.py build --out dist/secai-bundle.tar.gz
    python3 scripts/bundle.py build --source /opt/secai --allow-dirty
    python3 scripts/bundle.py model build --model data/models/qwen2.5-coder-1.5b-q4.gguf
    python3 scripts/bundle.py verify dist/secai-bundle.tar.gz
    python3 scripts/bundle.py verify dist/secai-models.tar

退出码：0 成功；1 校验失败（含包不存在/损坏）；2 参数或构建拒绝。
"""
from __future__ import annotations

import argparse
import errno
import gzip
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

TOOL = "sec-ai-bundle"
FORMAT = 1
MANIFEST_NAME = "MANIFEST.json"
KIND_CODE = "code"
KIND_MODELS = "models"
MODEL_DIR = "models"
# 防解压炸弹：源码包不该有超大文件或海量成员。
MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILES = 20000
# 清单本身有独立上限，不跟着代码包/模型包的文件上限走。
MAX_MANIFEST_BYTES = 1024 * 1024
# 模型权重包单独定上限：1.5B q4 GGUF 约 1 GB，留出多模型/更大权重的余量。
MAX_MODEL_FILE_BYTES = 8 * 1024 * 1024 * 1024
MAX_MODEL_TOTAL_BYTES = 16 * 1024 * 1024 * 1024

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_USAGE = 2

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".claude",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
    }
)
EXCLUDED_PREFIXES = ("data/tmp/", "data/chroma/", "data/hf_cache/", "data/audit/")
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".log", ".tgz", ".tar.gz", ".swp")
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
SECRET_NAMES = frozenset(
    {
        ".env",
        ".envrc",
        ".netrc",
        ".pgpass",
        ".npmrc",
        ".pypirc",
        ".dockercfg",
        ".git-credentials",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        "credentials.json",
        "secrets.json",
        "secrets.txt",
        "secret.txt",
    }
)


class BundleError(RuntimeError):
    """打包或校验失败。"""


def _relative(path: Path, source: Path) -> str:
    return path.relative_to(source).as_posix()


def _excluded(relative: str) -> bool:
    parts = PurePosixPath(relative).parts
    if any(part in EXCLUDED_DIRS for part in parts):
        return True
    if relative.startswith(EXCLUDED_PREFIXES):
        return True
    if relative.endswith(EXCLUDED_SUFFIXES):
        return True
    return PurePosixPath(relative).name == ".DS_Store"


def _secret_reason(relative: str) -> str | None:
    name = PurePosixPath(relative).name
    lower = name.lower()
    exempt = lower.endswith((".example", ".sample", ".template"))
    # 除 .env / .env.* 外，prod.env、secai.env 这类命名同样是密钥文件。
    if lower in SECRET_NAMES or lower.startswith(".env.") or lower.endswith(".env"):
        if exempt:
            return None
        return f"疑似密钥/配置文件：{relative}"
    if lower.endswith(SECRET_SUFFIXES) or any(
        lower.endswith(suffix + ".bak") for suffix in SECRET_SUFFIXES
    ):
        return f"疑似密钥文件：{relative}"
    return None


def _git(source: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(source), *args],
        capture_output=True,
        check=False,
        timeout=30,
    )


def _git_files(source: Path) -> list[str] | None:
    if not (source / ".git").exists():
        return None
    try:
        # 同时收未跟踪但未被忽略的文件，避免“新文件没进包却显示干净”。
        result = _git(
            source, "ls-files", "-z", "--cached", "--others", "--exclude-standard"
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise BundleError(f"无法读取 git 文件列表：{exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise BundleError(f"无法读取 git 文件列表：{detail or 'git 返回非零'}")
    return [os.fsdecode(item) for item in result.stdout.split(b"\0") if item]


def _walk_files(source: Path) -> list[str]:
    found = []
    for dirpath, dirnames, filenames in os.walk(source):
        current = Path(dirpath)
        kept = []
        for name in sorted(dirnames):
            relative = _relative(current / name, source) + "/"
            if _excluded(relative):
                continue
            if (current / name).is_symlink():
                raise BundleError(f"拒绝打包符号链接目录：{relative.rstrip('/')}")
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            found.append(_relative(current / name, source))
    return found


def collect_files(source: Path) -> list[str]:
    """收集要打包的相对路径：优先用 git 跟踪列表，否则遍历目录。"""
    listed = _git_files(source)
    files = []
    for relative in listed if listed is not None else _walk_files(source):
        if _excluded(relative):
            continue
        if relative == MANIFEST_NAME:
            raise BundleError(f"源码根目录已有 {MANIFEST_NAME}，会与清单冲突")
        reason = _secret_reason(relative)
        if reason:
            raise BundleError(f"{reason}；请先移出仓库再打包")
        path = source / relative
        if path.is_symlink():
            raise BundleError(f"拒绝打包符号链接：{relative}")
        if not path.is_file():
            raise BundleError(f"文件不存在或不是普通文件：{relative}")
        files.append(relative)
    return sorted(set(files))


def _file_digest(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _git_state(source: Path) -> tuple[str, bool]:
    if not (source / ".git").exists():
        return "", False
    try:
        head = _git(source, "rev-parse", "HEAD")
        status = _git(source, "status", "--porcelain")
    except (OSError, subprocess.SubprocessError) as exc:
        raise BundleError(f"无法读取 git 状态：{exc}") from exc
    if head.returncode != 0 or status.returncode != 0:
        raise BundleError("无法读取 git 状态；请确认仓库权限，或移除非 git 目录后重试")
    commit = head.stdout.decode("ascii", "replace").strip()
    return commit, bool(status.stdout.strip())


def _base_manifest(source: Path, created_at: str | None) -> dict:
    commit, dirty = _git_state(source)
    return {
        "tool": TOOL,
        "format": FORMAT,
        "created_at": created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root": source.name,
        "commit": commit,
        "dirty": dirty,
    }


def _read_source_file(path: Path, relative: str) -> bytes:
    """读一次并返回字节；哈希与打包都用这份数据，避免二次读取被替换。"""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BundleError(f"拒绝打包符号链接：{relative}") from exc
        raise BundleError(f"无法读取 {relative}：{exc.strerror or exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BundleError(f"不是普通文件：{relative}")
        if info.st_size > MAX_FILE_BYTES:
            raise BundleError(f"文件过大：{relative}")
        chunks = []
        remaining = MAX_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(1 << 20, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > MAX_FILE_BYTES:
        raise BundleError(f"文件在读取过程中变大：{relative}")
    return data


def _tar_info(name: str, size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o644
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def _write_archive(source: Path, files: list[str], meta: dict, fd: int) -> dict:
    """流式写包：每个文件只读一次，同一份字节用于哈希与归档。"""
    entries = []
    total = 0
    with os.fdopen(fd, "wb") as raw:
        with gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=9
        ) as gz:
            with tarfile.open(
                fileobj=gz, mode="w", format=tarfile.PAX_FORMAT
            ) as tar:
                for relative in files:
                    if len(entries) >= MAX_FILES:
                        raise BundleError(f"文件数超过上限 {MAX_FILES}")
                    data = _read_source_file(source / relative, relative)
                    total += len(data)
                    if total > MAX_TOTAL_BYTES:
                        raise BundleError("总大小超过上限")
                    entries.append(
                        {
                            "path": relative,
                            "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                        }
                    )
                    tar.addfile(_tar_info(relative, len(data)), io.BytesIO(data))
                manifest = {**meta, "count": len(entries), "files": entries}
                payload = json.dumps(manifest, ensure_ascii=False, indent=2).encode(
                    "utf-8"
                )
                tar.addfile(
                    _tar_info(MANIFEST_NAME, len(payload)), io.BytesIO(payload)
                )
    return manifest


class _HashingReader:
    """边读边算 SHA-256：模型权重大，不能整份读进内存。"""

    def __init__(self, handle) -> None:
        self._handle = handle
        self.digest = hashlib.sha256()
        self.count = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self._handle.read(size)
        if chunk:
            self.digest.update(chunk)
            self.count += len(chunk)
        return chunk


def _limits(kind: str) -> tuple[int, int]:
    if kind == KIND_MODELS:
        return MAX_MODEL_FILE_BYTES, MAX_MODEL_TOTAL_BYTES
    return MAX_FILE_BYTES, MAX_TOTAL_BYTES


def _model_entries(models: list[Path]) -> list[tuple[str, Path]]:
    """校验待打包的权重文件，返回 (包内文件名, 源路径)。"""
    if not models:
        raise BundleError("至少需要一个 --model 权重文件")
    entries: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for item in models:
        path = item.expanduser()
        name = path.name
        if path.is_symlink():
            raise BundleError(f"拒绝打包符号链接：{name}")
        if not path.is_file():
            raise BundleError(f"模型文件不存在或不是普通文件：{name}")
        if name in seen:
            raise BundleError(f"模型文件名重复：{name}")
        if name.startswith(".") or name == MANIFEST_NAME or "\\" in name:
            raise BundleError(f"模型文件名不合法：{name}")
        seen.add(name)
        entries.append((name, path))
    if len(entries) > MAX_FILES:
        raise BundleError(f"模型文件数超过上限 {MAX_FILES}")
    return entries


def _open_model(path: Path, name: str) -> tuple[int, int]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BundleError(f"拒绝打包符号链接：{name}") from exc
        raise BundleError(f"无法读取 {name}：{exc.strerror or exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BundleError(f"不是普通文件：{name}")
        if info.st_size <= 0:
            raise BundleError(f"模型文件为空：{name}")
        if info.st_size > MAX_MODEL_FILE_BYTES:
            raise BundleError(f"模型文件过大：{name}")
    except BundleError:
        os.close(fd)
        raise
    return fd, info.st_size


def _write_model_archive(
    models: list[tuple[str, Path]], meta: dict, fd: int
) -> dict:
    """写模型包：不压缩（GGUF 已压缩），每个文件流式读一次、边读边算哈希。"""
    entries = []
    total = 0
    with os.fdopen(fd, "wb") as raw:
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, path in models:
                model_fd, size = _open_model(path, name)
                total += size
                if total > MAX_MODEL_TOTAL_BYTES:
                    os.close(model_fd)
                    raise BundleError("模型总大小超过上限")
                with os.fdopen(model_fd, "rb") as handle:
                    reader = _HashingReader(handle)
                    try:
                        tar.addfile(_tar_info(f"{MODEL_DIR}/{name}", size), reader)
                    except OSError as exc:
                        raise BundleError(f"读取 {name} 时文件被截断：{exc}") from exc
                    if reader.count != size:
                        raise BundleError(f"文件在打包过程中被改动：{name}")
                    # tar 只读 stat 时的大小；文件变长时必须报错，不能静默截断
                    if handle.read(1):
                        raise BundleError(f"文件在打包过程中变大：{name}")
                entries.append(
                    {
                        "path": f"{MODEL_DIR}/{name}",
                        "size": reader.count,
                        "sha256": reader.digest.hexdigest(),
                    }
                )
            manifest = {**meta, "count": len(entries), "files": entries}
            payload = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
            tar.addfile(_tar_info(MANIFEST_NAME, len(payload)), io.BytesIO(payload))
    return manifest


def build_models(
    models: list[Path],
    out: Path,
    *,
    created_at: str | None = None,
) -> dict:
    """构建模型权重包；与代码包分离，清单同样含逐文件 SHA-256。"""
    entries = _model_entries(models)
    target = out.expanduser()
    if target.is_symlink():
        raise BundleError(f"拒绝写入符号链接：{target}")
    target = target.resolve()
    for _, path in entries:
        if target == path.resolve():
            raise BundleError("输出路径不能覆盖模型文件本身")
    meta = {
        "tool": TOOL,
        "format": FORMAT,
        "kind": KIND_MODELS,
        "created_at": created_at
        or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root": MODEL_DIR,
        "commit": "",
        "dirty": False,
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    # 唯一临时文件：既避免覆盖同名输入，也避免和另一个并发打包抢同一个 .tmp
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o640)
        manifest = _write_model_archive(entries, meta, fd)
        os.replace(temporary, target)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    size, sha256 = _file_digest(target)
    return {
        "out": str(target),
        "count": manifest["count"],
        "bytes": size,
        "sha256": sha256,
        "models": [entry["path"] for entry in manifest["files"]],
    }


def _check_out(path: Path, source: Path) -> Path:
    target = path.expanduser()
    if target.is_symlink():
        raise BundleError(f"拒绝写入符号链接：{target}")
    target = target.resolve()
    try:
        relative = target.relative_to(source).as_posix()
    except ValueError:
        return target
    if not _excluded(relative):
        raise BundleError(
            f"输出路径在被扫描目录内且不会被排除：{target}；请用 dist/ 或目录外路径"
        )
    return target


def build(
    source: Path,
    out: Path,
    *,
    allow_dirty: bool = False,
    created_at: str | None = None,
) -> dict:
    source = source.expanduser().resolve()
    if not source.is_dir():
        raise BundleError(f"源码目录不存在：{source}")
    meta = _base_manifest(source, created_at)
    if meta["dirty"] and not allow_dirty:
        raise BundleError("工作区有未提交改动；先提交，或显式加 --allow-dirty")
    files = collect_files(source)
    target = _check_out(out, source)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temporary, flags, 0o640)
    try:
        os.fchmod(fd, 0o640)
        manifest = _write_archive(source, files, meta, fd)
        os.replace(temporary, target)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    size, sha256 = _file_digest(target)
    return {
        "out": str(target),
        "count": manifest["count"],
        "bytes": size,
        "sha256": sha256,
        "commit": manifest["commit"],
        "dirty": manifest["dirty"],
    }


def _safe_member(name: str) -> PurePosixPath:
    if not name or name.startswith("/") or "\\" in name:
        raise BundleError(f"压缩包成员路径不安全：{name!r}")
    path = PurePosixPath(name)
    if ".." in path.parts or path.is_absolute():
        raise BundleError(f"压缩包成员路径不安全：{name!r}")
    return path


def _manifest_from_member(tar: tarfile.TarFile, member: tarfile.TarInfo) -> dict:
    if member.size > MAX_MANIFEST_BYTES:
        raise BundleError(f"{MANIFEST_NAME} 过大")
    handle = tar.extractfile(member)
    if handle is None:
        raise BundleError(f"无法读取 {MANIFEST_NAME}")
    try:
        data = json.loads(handle.read().decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BundleError(f"{MANIFEST_NAME} 不是合法 JSON：{exc}") from exc
    if not isinstance(data, dict):
        raise BundleError(f"{MANIFEST_NAME} 结构不对")
    if data.get("tool") != TOOL or data.get("format") != FORMAT:
        raise BundleError("不是受支持的 Sec-AI 离线包")
    entries = data.get("files")
    if not isinstance(entries, list):
        raise BundleError(f"{MANIFEST_NAME} 缺少 files 列表")
    return data


def verify(path: Path) -> dict:
    path = path.expanduser()
    try:
        handle = tarfile.open(path, "r:*")
    except (OSError, tarfile.TarError, EOFError, zlib.error) as exc:
        raise BundleError(f"无法读取压缩包 {path}：{exc}") from exc
    try:
        with handle as tar:
            members = {}
            manifest_member = None
            declared = 0
            # 逐条迭代，先卡成员数/大小，避免恶意包头把内存吃满。
            for member in tar:
                name = _safe_member(member.name).as_posix()
                if name in members:
                    raise BundleError(f"压缩包成员重复：{name}")
                if not member.isfile():
                    raise BundleError(f"压缩包只允许普通文件：{name}")
                # 先按最宽松的模型包上限卡一遍，读完清单后再按类型收紧。
                # 清单在包尾，读它之前不知道 kind，只能用最宽上限；恶意 code 包
                # 最多被解压 16 GB，与校验一个合法 16 GB 模型包同量级，且 verify
                # 本来就要读完所有成员算哈希，没有放大效应。
                # 清单不计入总量：构建端按“权重总量 <= 上限”放行，两端口径要一致。
                if name != MANIFEST_NAME:
                    if member.size > MAX_MODEL_FILE_BYTES:
                        raise BundleError(f"压缩包成员过大：{name}")
                    declared += member.size
                    if declared > MAX_MODEL_TOTAL_BYTES:
                        raise BundleError("压缩包解压后总大小超过上限")
                members[name] = member
                if len(members) > MAX_FILES + 1:
                    raise BundleError(f"压缩包成员数超过上限 {MAX_FILES}")
                if name == MANIFEST_NAME:
                    manifest_member = member
            if manifest_member is None:
                raise BundleError(f"压缩包缺少 {MANIFEST_NAME}")
            manifest = _manifest_from_member(tar, manifest_member)
            kind = str(manifest.get("kind") or KIND_CODE)
            if kind not in (KIND_CODE, KIND_MODELS):
                raise BundleError(f"未知的包类型：{kind}")
            file_limit, total_limit = _limits(kind)
            if file_limit < MAX_MODEL_FILE_BYTES:
                for name, member in members.items():
                    if name != MANIFEST_NAME and member.size > file_limit:
                        raise BundleError(f"压缩包成员过大：{name}")
            listed = {}
            total = 0
            for entry in manifest["files"]:
                if not isinstance(entry, dict):
                    raise BundleError("清单条目结构不对")
                name = _safe_member(str(entry.get("path") or "")).as_posix()
                if name == MANIFEST_NAME:
                    raise BundleError(f"清单不能把 {MANIFEST_NAME} 列为文件")
                if name in listed:
                    raise BundleError(f"清单条目重复：{name}")
                size = entry.get("size")
                if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                    raise BundleError(f"清单文件大小不合法：{name}")
                if size > file_limit:
                    raise BundleError(f"清单文件过大：{name}")
                total += size
                listed[name] = entry
            if len(listed) > MAX_FILES:
                raise BundleError(f"清单文件数超过上限 {MAX_FILES}")
            if total > total_limit:
                raise BundleError("清单总大小超过上限")
            if kind == KIND_MODELS:
                # 模型包只允许 models/<文件名>：解压目标通常是安装根目录，
                # 不能让清单把文件写到 venv/bin 等其它位置。
                if not listed:
                    raise BundleError("模型包不能为空")
                prefix = MODEL_DIR + "/"
                for name in listed:
                    rest = name[len(prefix):] if name.startswith(prefix) else ""
                    if not rest or "/" in rest:
                        raise BundleError(
                            f"模型包只允许 {MODEL_DIR}/<文件名>：{name}"
                        )
            count = manifest.get("count")
            if (
                not isinstance(count, int)
                or isinstance(count, bool)
                or count != len(listed)
            ):
                raise BundleError("清单 count 与文件数不一致")
            extra = set(members) - set(listed) - {MANIFEST_NAME}
            if extra:
                raise BundleError(f"压缩包有多余文件：{', '.join(sorted(extra))}")
            missing = set(listed) - set(members)
            if missing:
                raise BundleError(f"压缩包缺少文件：{', '.join(sorted(missing))}")
            for name, entry in listed.items():
                member = members[name]
                if member.size != entry["size"]:
                    raise BundleError(f"文件大小与清单不符（可能被篡改）：{name}")
                stream = tar.extractfile(member)
                if stream is None:
                    raise BundleError(f"无法读取 {name}")
                digest = hashlib.sha256()
                size = 0
                for chunk in iter(lambda: stream.read(1 << 20), b""):
                    digest.update(chunk)
                    size += len(chunk)
                if size != entry["size"] or digest.hexdigest() != entry.get("sha256"):
                    raise BundleError(f"文件校验失败（可能被篡改）：{name}")
    except (tarfile.TarError, EOFError, zlib.error) as exc:
        raise BundleError(f"压缩包损坏或不完整：{exc}") from exc
    return {
        "out": str(path),
        "count": len(listed),
        "kind": kind,
        "commit": manifest.get("commit", ""),
        "created_at": manifest.get("created_at", ""),
        "dirty": bool(manifest.get("dirty")),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bundle.py",
        description="Sec-AI 离线升级包：构建带 SHA-256 清单的 tar.gz，并在解压前校验。",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("build", help="构建离线包")
    make.add_argument("--source", default=str(BASE_DIR), help="源码目录（默认仓库根）")
    make.add_argument(
        "--out", default=str(BASE_DIR / "dist" / "secai-bundle.tar.gz"), help="输出路径"
    )
    make.add_argument(
        "--allow-dirty", action="store_true", help="允许打包未提交的工作区（不推荐）"
    )
    make.add_argument(
        "--created-at",
        help="覆盖清单里的构建时间（ISO 8601），用于复现同一份包",
    )
    model = sub.add_parser("model", help="模型权重包（与代码包分离）")
    model_sub = model.add_subparsers(dest="model_command", required=True)
    model_build = model_sub.add_parser("build", help="构建模型权重包（不压缩）")
    model_build.add_argument(
        "--model",
        action="append",
        default=[],
        metavar="PATH",
        help="权重文件（如 GGUF），可重复；包内路径为 models/<文件名>",
    )
    model_build.add_argument(
        "--out",
        default=str(BASE_DIR / "dist" / "secai-models.tar"),
        help="输出路径",
    )
    model_build.add_argument(
        "--created-at",
        help="覆盖清单里的构建时间（ISO 8601），用于复现同一份包",
    )
    check = sub.add_parser("verify", help="校验离线包（代码包或模型包，只读，不解压）")
    check.add_argument("path", help="离线包路径")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "model":
            summary = build_models(
                [Path(item) for item in args.model],
                Path(args.out),
                created_at=args.created_at,
            )
            print(
                f"已生成：{summary['out']}\n"
                f"模型 {summary['count']} 个 · {summary['bytes']} 字节 · "
                f"sha256 {summary['sha256']}"
            )
            for name in summary["models"]:
                print(f"  {name}")
            return EXIT_OK
        if args.command == "build":
            summary = build(
                Path(args.source),
                Path(args.out),
                allow_dirty=args.allow_dirty,
                created_at=args.created_at,
            )
            print(
                f"已生成：{summary['out']}\n"
                f"文件 {summary['count']} 个 · {summary['bytes']} 字节 · "
                f"sha256 {summary['sha256']}"
            )
            if summary["dirty"]:
                print("警告：包内含未提交改动（--allow-dirty）", file=sys.stderr)
            if not summary["commit"]:
                print("提示：未检测到 git 提交号", file=sys.stderr)
            return EXIT_OK
        summary = verify(Path(args.path))
        kind = "模型权重包" if summary["kind"] == KIND_MODELS else "代码包"
        print(
            f"校验通过：{summary['out']}\n"
            f"类型 {kind} · 文件 {summary['count']} 个 · "
            f"提交 {summary['commit'] or '未知'} · "
            f"构建于 {summary['created_at'] or '未知'}"
        )
        if summary["dirty"]:
            print("警告：该包由未提交的工作区构建", file=sys.stderr)
        return EXIT_OK
    except BundleError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return EXIT_INVALID if args.command == "verify" else EXIT_USAGE
    except OSError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
