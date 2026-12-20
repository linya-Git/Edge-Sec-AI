"""CSIC 研判层结构化特征抽取单测。"""
import unittest

from bench.real.csic_eval import Request
from bench.real.csic_features import feature_names, feature_vector


def _vec(req):
    return dict(zip(feature_names(), feature_vector(req)))


class FeatureVectorTest(unittest.TestCase):
    def test_vector_length_matches_names(self):
        req = Request("GET", "http://x/a.jsp?id=1", "HTTP/1.1", {}, "")
        self.assertEqual(len(feature_vector(req)), len(feature_names()))

    def test_method_flags(self):
        self.assertEqual(_vec(Request("GET", "http://x/", "HTTP/1.1"))["method_get"], 1.0)
        self.assertEqual(_vec(Request("POST", "http://x/", "HTTP/1.1"))["method_post"], 1.0)
        self.assertEqual(_vec(Request("PUT", "http://x/", "HTTP/1.1"))["method_other"], 1.0)

    def test_param_name_a_suffix(self):
        plain = _vec(Request("GET", "http://x/a.jsp?id=1", "HTTP/1.1"))
        mutated = _vec(Request("GET", "http://x/a.jsp?idA=1", "HTTP/1.1"))
        self.assertEqual(plain["param_name_A_suffix"], 0.0)
        self.assertEqual(mutated["param_name_A_suffix"], 1.0)

    def test_value_weird_tail(self):
        normal = _vec(Request("GET", "http://x/a.jsp?id=1&precio=85", "HTTP/1.1"))
        tail = _vec(Request("GET", "http://x/a.jsp?precio=85%2F", "HTTP/1.1"))
        self.assertEqual(normal["value_weird_tail"], 0.0)
        self.assertEqual(tail["value_weird_tail"], 1.0)

    def test_precio_out_of_range(self):
        ok = _vec(Request("GET", "http://x/a.jsp?precio=85", "HTTP/1.1"))
        bad = _vec(Request("GET", "http://x/a.jsp?precio=99999", "HTTP/1.1"))
        self.assertEqual(ok["precio_out_of_range"], 0.0)
        self.assertEqual(bad["precio_out_of_range"], 1.0)

    def test_path_backup_ext_and_long_digits(self):
        bak = _vec(Request("GET", "http://x/a.jsp.bak", "HTTP/1.1"))
        self.assertEqual(bak["path_backup_ext"], 1.0)
        digits = _vec(Request("GET", "http://x/1234567890123.jsp", "HTTP/1.1"))
        self.assertEqual(digits["path_long_digits"], 1.0)

    def test_header_flags(self):
        req = Request("GET", "http://x/", "HTTP/1.1",
                      {"Referer": "http://x/", "Cookie": "a=b"}, "")
        v = _vec(req)
        self.assertEqual(v["hdr_referer"], 1.0)
        self.assertEqual(v["hdr_cookie"], 1.0)
        self.assertEqual(v["hdr_content_type"], 0.0)

    def test_body_params_counted(self):
        req = Request("POST", "http://x/a.jsp", "HTTP/1.1", {}, "id=1&precio=85")
        v = _vec(req)
        self.assertEqual(v["param_count"], 2.0)
        self.assertEqual(v["has_body"], 1.0)


if __name__ == "__main__":
    unittest.main()
