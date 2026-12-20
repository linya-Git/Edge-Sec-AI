"""CSIC 逐桶归类纯函数测试（不读数据集）。"""
import unittest

from bench.real.csic_bucket_eval import classify_bucket
from bench.real.csic_eval import Request


def _req(url, body="", method="GET"):
    return Request(method, url, "HTTP/1.1", {}, body)


class ClassifyBucketTest(unittest.TestCase):
    def test_waitfor_bucket(self):
        self.assertEqual(
            classify_bucket(_req("/x?id=1';WAITFOR DELAY '0:0:5'--")),
            "1_waitfor",
        )

    def test_ssi_bucket(self):
        # query 经 URL 编码，decoded_text 还原成 <!--#include 形态
        self.assertEqual(
            classify_bucket(_req("/x?f=%3C%21--%23include%20file%3Dx")), "4_ssi")

    def test_path_concat_bucket(self):
        self.assertEqual(
            classify_bucket(_req("/tienda1/global/menum.jsp/123")),
            "9_path_concat",
        )

    def test_param_a_suffix_bucket(self):
        self.assertEqual(
            classify_bucket(_req("/x?idA=1")), "11_param_A_suffix")

    def test_provincia_not_a_suffix(self):
        # 西语字段 provincia 不能因大小写不敏感被误判成 A 后缀桶
        self.assertEqual(
            classify_bucket(_req("/x?provincia=barcelona")), "14_residual")

    def test_backup_ext_bucket(self):
        self.assertEqual(
            classify_bucket(_req("/tienda1/publico/index.bak")), "13_backup_ext")

    def test_residual_bucket(self):
        self.assertEqual(
            classify_bucket(_req("/tienda1/publico/registro.jsp?user=1")),
            "14_residual",
        )

    def test_bucket_names_cover_all(self):
        from bench.real.csic_bucket_eval import BUCKET_NAMES

        self.assertEqual(len(BUCKET_NAMES), 14)


if __name__ == "__main__":
    unittest.main()
