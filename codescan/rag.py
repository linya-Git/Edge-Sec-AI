"""RAG 层：ChromaDB + BAAI/bge-small-zh-v1.5（CPU）本地检索修复模板。

设计要点：
- 向量库落盘到本地目录，不依赖任何外部服务；
- embedding 模型强制使用 bge-small-zh-v1.5，CPU 推理，内存占用很小；
- 文档向量不加指令前缀，查询向量加 BGE 官方中文检索指令；
- 先做漏洞类型/别名精确匹配，命中不了再走向量检索，保证演示结果稳定。
"""
from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Optional

log = logging.getLogger("secai.rag")

DEFAULT_EMBED_MODEL = "BAAI/bge-small-zh-v1.5"
QUERY_INSTRUCTION = "为这个句子生成表示以用于检索相关文章："
COLLECTION_NAME = "vuln_templates"
SEED_VERSION = "1"


class RagError(RuntimeError):
    """RAG 初始化或检索失败。"""


def _make_embedding_function(model):
    """把已加载的 SentenceTransformer 包装成 Chroma 的 EmbeddingFunction。"""
    from chromadb.api.types import Documents, EmbeddingFunction, Embeddings

    class _BgeEmbedding(EmbeddingFunction):
        def __call__(self, input: Documents) -> Embeddings:
            vectors = model.encode(
                list(input),
                normalize_embeddings=True,
                batch_size=16,
                show_progress_bar=False,
            )
            return [v.tolist() for v in vectors]

        def name(self) -> str:
            return "secai-bge-small-zh-v1.5"

        def get_config(self) -> dict:
            return {"model_name": DEFAULT_EMBED_MODEL}

        @classmethod
        def build_from_config(cls, config):  # pragma: no cover - 本 Demo 显式传入实例
            raise NotImplementedError("请通过 RagStore 构造 embedding function")

    return _BgeEmbedding()


class RagStore:
    """本地修复模板知识库。"""

    def __init__(
        self,
        persist_dir: str,
        templates_path: str,
        model_name: str | None = None,
        device: str = "cpu",
        min_score: float = 0.30,
    ) -> None:
        self.persist_dir = Path(persist_dir)
        self.templates_path = Path(templates_path)
        self.model_name = model_name or os.getenv("EMBED_MODEL", DEFAULT_EMBED_MODEL)
        self.min_score = min_score
        self._encode_lock = threading.Lock()

        if not self.templates_path.exists():
            raise RagError(f"模板库不存在：{self.templates_path}")
        try:
            self.templates = json.loads(self.templates_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise RagError(f"templates.json 不是合法 JSON：{exc}") from exc
        if not isinstance(self.templates, list) or not self.templates:
            raise RagError("templates.json 必须是非空数组")

        os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
        try:
            from sentence_transformers import SentenceTransformer
        except Exception as exc:  # pragma: no cover - 依赖缺失时给出可读错误
            raise RagError(f"无法导入 sentence-transformers：{exc}") from exc

        log.info("加载 embedding 模型 %s（device=%s）…", self.model_name, device)
        self.model = SentenceTransformer(self.model_name, device=device)
        self._collection = self._open_collection()
        log.info("RAG 就绪：%s", self.stats())

    # ---------- 初始化 ----------

    def _open_collection(self):
        try:
            import chromadb
            from chromadb.config import Settings
        except Exception as exc:  # pragma: no cover
            raise RagError(f"无法导入 chromadb：{exc}") from exc

        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self._client = chromadb.PersistentClient(
            path=str(self.persist_dir),
            settings=Settings(anonymized_telemetry=False),
        )
        embedding_fn = _make_embedding_function(self.model)

        collection = None
        try:
            collection = self._client.get_collection(
                COLLECTION_NAME, embedding_function=embedding_fn
            )
            if (collection.metadata or {}).get("seed_version") != SEED_VERSION:
                log.info("模板库版本变化，重建集合")
                self._client.delete_collection(COLLECTION_NAME)
                collection = None
        except Exception as exc:
            log.info("未找到可用集合（%s），重新创建", exc)
            try:
                self._client.delete_collection(COLLECTION_NAME)
            except Exception:
                pass
            collection = None

        if collection is None:
            collection = self._client.create_collection(
                name=COLLECTION_NAME,
                embedding_function=embedding_fn,
                metadata={"hnsw:space": "cosine", "seed_version": SEED_VERSION},
            )
            self._seed(collection)
        return collection

    def _seed(self, collection) -> None:
        docs: list[str] = []
        ids: list[str] = []
        metas: list[dict] = []

        for item in self.templates:
            vuln_type = str(item["vuln_type"])
            aliases = [str(a) for a in item.get("aliases", [])]
            description = str(item.get("description", ""))
            docs.append(
                f"{vuln_type}（{item.get('cwe', '')}）。{description} "
                f"关键词：{'、'.join(aliases)}"
            )
            ids.append(str(item["id"]))
            metas.append(
                {
                    "vuln_type": vuln_type,
                    "cwe": str(item.get("cwe", "")),
                    "language": str(item.get("language", "python")),
                    "template": str(item.get("template", "")),
                    "description": description,
                    "aliases": "|".join(aliases),
                }
            )

        collection.add(ids=ids, documents=docs, metadatas=metas)
        log.info("已写入 %d 条修复模板", len(ids))

    # ---------- 检索 ----------

    def retrieve(self, query: str, k: int = 1) -> Optional[dict]:
        """按漏洞类型检索修复模板；返回 None 表示没有足够可信的模板。"""
        q = (query or "").strip()
        if not q:
            return None

        exact = self._exact_match(q)
        if exact is not None:
            return {
                "vuln_type": exact["vuln_type"],
                "template": exact.get("template", ""),
                "description": exact.get("description", ""),
                "cwe": exact.get("cwe", ""),
                "score": 1.0,
                "method": "exact",
            }

        try:
            with self._encode_lock:
                vector = self.model.encode(
                    [QUERY_INSTRUCTION + q],
                    normalize_embeddings=True,
                    show_progress_bar=False,
                )[0].tolist()
            result = self._collection.query(
                query_embeddings=[vector],
                n_results=max(1, int(k)),
                include=["metadatas", "distances"],
            )
        except Exception as exc:
            raise RagError(f"向量检索失败：{exc}") from exc

        metadatas = (result.get("metadatas") or [[]])[0]
        distances = (result.get("distances") or [[]])[0]
        if not metadatas:
            return None

        meta = metadatas[0] or {}
        distance = float(distances[0]) if distances else 1.0
        score = max(0.0, 1.0 - distance)
        if score < self.min_score:
            log.info("RAG 相似度不足（%.2f < %.2f），放弃模板", score, self.min_score)
            return None

        return {
            "vuln_type": meta.get("vuln_type", q),
            "template": meta.get("template", ""),
            "description": meta.get("description", ""),
            "cwe": meta.get("cwe", ""),
            "score": score,
            "method": "vector",
        }

    def _exact_match(self, query: str) -> Optional[dict]:
        qn = query.strip().lower()
        for item in self.templates:
            keys = [item.get("vuln_type", ""), item.get("cwe", "")]
            keys.extend(item.get("aliases", []))
            for key in keys:
                kn = str(key).strip().lower()
                if not kn:
                    continue
                if kn in qn or qn in kn:
                    return item
        return None

    # ---------- 状态 ----------

    def stats(self) -> str:
        try:
            count = self._collection.count()
        except Exception:
            count = -1
        return f"{count} 条模板 · {self.model_name} · CPU"

    @property
    def count(self) -> int:
        try:
            return int(self._collection.count())
        except Exception:
            return -1
