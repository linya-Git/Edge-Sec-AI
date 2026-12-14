"""日志尾随器：轮询本地日志文件的新增内容，供常驻引擎消费。

只读：不写回被监视文件，不连接文件里的地址，不执行文件里的命令。
职责只有三件：
- 从末尾开始，只处理「启动后新增」的行（--from-start 可先补扫已有内容）；
- 处理半行（无换行结尾）与文件轮转/截断；
- 攒批：满 batch_lines 行或等满 batch_seconds 秒即吐出一批，供上层研判。

秒级预算：本模块只做字节读取与切行，不做任何模型调用，属于采集阶段（<100ms）。
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Callable, List, Optional

MAX_LINE_BYTES = 64 * 1024


def _decode(raw: bytes) -> str:
    """按 UTF-8 解码，容忍坏字节；去掉行尾换行。"""
    return raw.decode("utf-8", errors="replace").rstrip("\r\n")


class LogFollower:
    """轮询式日志尾随器。

    处理三类情形：
    - 正常追加：读到新字节就按换行切行；
    - 截断（truncate）：文件变小则重置偏移，从头再读；
    - 轮转（rotate）：inode 变化则放弃旧句柄、打开新文件继续读。

    半行（末尾无换行）会缓存在 buffer 里，等下次读齐或达到单行上限时输出。
    """

    def __init__(
        self,
        path: Path | str,
        *,
        from_start: bool = False,
        batch_lines: int = 20,
        batch_seconds: float = 3.0,
        poll_seconds: float = 0.5,
    ) -> None:
        self.path = Path(path)
        self.batch_lines = max(1, int(batch_lines))
        self.batch_seconds = max(0.0, float(batch_seconds))
        self.poll_seconds = max(0.01, float(poll_seconds))
        self.from_start = from_start
        self._handle = None
        self._ino: Optional[int] = None
        self._offset = 0
        self._last_size = 0
        self.buffer = b""
        self._discard_overlong = False

    def _open_at_end(self) -> None:
        """打开文件；默认跳到末尾（只看新增），--from-start 则从头读。"""
        self._handle = open(self.path, "rb")
        self._ino = os.fstat(self._handle.fileno()).st_ino
        if self.from_start:
            self._handle.seek(0)
        else:
            self._handle.seek(0, os.SEEK_END)
        self._offset = self._handle.tell()
        # _last_size 记「打开/上次读到时」的文件大小，用于识别后续截断。
        self._last_size = self._offset

    def _stat_ino(self) -> Optional[int]:
        try:
            return self.path.stat().st_ino
        except OSError:
            return None

    def _flush_lines(self, force: bool = False) -> List[str]:
        """把 buffer 按换行切成完整行；force 时连末尾半行一起输出（截断/收尾）。"""
        lines: List[str] = []
        while True:
            idx = self.buffer.find(b"\n")
            if idx == -1:
                break
            raw = self.buffer[:idx]
            self.buffer = self.buffer[idx + 1:]
            text = _decode(raw[:MAX_LINE_BYTES])
            if text.strip():
                lines.append(text)
        if force and self.buffer:
            text = _decode(self.buffer)
            self.buffer = b""
            if text.strip():
                lines.append(text)
        return lines

    def _read_once(self) -> List[str]:
        """读一次文件，返回完整行列表（可能为空）。"""
        if self._handle is None:
            if not self.path.is_file():
                return []
            try:
                self._open_at_end()
            except FileNotFoundError:
                return []

        try:
            stat = self.path.stat()
        except FileNotFoundError:
            # 轮转 rename 与新文件创建之间的空档：等待下一次 poll。
            return []
        pos = self._handle.tell()
        # 轮转：inode 变了 → 重开新文件从头读
        if stat.st_ino != self._ino:
            self._handle.close()
            self._handle = None
            self.buffer = b""
            self._discard_overlong = False
            try:
                self._open_at_end()
            except FileNotFoundError:
                return []
            self._handle.seek(0)
            self._offset = 0
            self._last_size = stat.st_size
        # 截断（copytruncate）：文件比上次记录的大小还小，或读取位置越过文件末尾
        # → 判为被截断重写，从头读。只看 pos>st_size 不够：新内容可能比旧偏移长。
        elif pos > stat.st_size or stat.st_size < self._last_size:
            self._handle.seek(0)
            self._offset = 0
            self.buffer = b""
            self._discard_overlong = False
            self._last_size = stat.st_size
        else:
            self._last_size = stat.st_size

        data = self._handle.read()
        if not data:
            return []
        self._offset += len(data)
        if self._discard_overlong:
            boundary = data.find(b"\n")
            if boundary < 0:
                return []
            data = data[boundary + 1:]
            self._discard_overlong = False
        self.buffer += data
        # 先吐出所有完整行；不能把整批 >64KB 的正常行当作一条超长行。
        lines = self._flush_lines()
        # 无换行的单行超限时吐出截断预览，丢弃该行后续字节直到换行。
        if len(self.buffer) > MAX_LINE_BYTES:
            text = _decode(self.buffer[:MAX_LINE_BYTES])
            self.buffer = b""
            self._discard_overlong = True
            if text.strip():
                lines.append(text)
        return lines

    def follow(
        self,
        emit: Callable[[List[str]], None],
        *,
        should_stop: Callable[[], bool] = lambda: False,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        max_batches: Optional[int] = None,
        max_polls: Optional[int] = None,
    ) -> int:
        """常驻循环：攒够一批就回调 emit(行列表)，返回已处理的批数。

        满足任一条件即吐批：满 batch_lines 行、等满 batch_seconds 秒、或 should_stop。
        max_batches 供测试用（吐够批数即停）；max_polls 限制轮询次数，
        避免空日志时空转（生产传 None 表示一直跑，靠 should_stop/信号退出）。
        """
        pending: List[str] = []
        batch_start = clock()
        batches = 0
        polls = 0

        while not should_stop():
            polls += 1
            got = self._read_once()
            pending.extend(got)
            # 逐行检查阈值：满 batch_lines 即吐，不受单次读取行数影响。
            while len(pending) >= self.batch_lines:
                emit(pending[: self.batch_lines])
                batches += 1
                pending = pending[self.batch_lines:]
                batch_start = clock()
                if max_batches is not None and batches >= max_batches:
                    break
            if max_batches is not None and batches >= max_batches:
                break

            due_time = (clock() - batch_start) >= self.batch_seconds
            if pending and due_time:
                emit(pending)
                batches += 1
                pending = []
                batch_start = clock()
                if max_batches is not None and batches >= max_batches:
                    break

            if max_polls is not None and polls >= max_polls:
                break
            sleep(self.poll_seconds)

        if pending:
            emit(pending)
            batches += 1
        return batches

    def close(self) -> None:
        """关闭文件句柄；配合 with 使用避免 ResourceWarning。"""
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def __enter__(self) -> "LogFollower":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


__all__ = ["LogFollower", "MAX_LINE_BYTES"]
