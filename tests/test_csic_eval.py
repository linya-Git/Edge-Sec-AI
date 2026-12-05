import os
import tempfile
import unittest

from bench.real.csic_eval import parse_requests

ATTACK_SAMPLE = "\n".join([
    "GET http://localhost:8080/tienda1/a.jsp?id=%27%3B+DROP+TABLE+x HTTP/1.1",
    "User-Agent: test-agent",
    "Host: localhost:8080",
    "",
    "",
    "POST http://localhost:8080/tienda1/b.jsp HTTP/1.1",
    "Content-Length: 27",
    "",
    "login=bob&pwd=%3Cscript%3E",
    "",
    "--",
    "",
])


class ParseRequestsTest(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".txt", text=True)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(ATTACK_SAMPLE)

    def tearDown(self):
        os.unlink(self.path)

    def test_counts_all_methods(self):
        reqs, stats = parse_requests(self.path)
        self.assertEqual(len(reqs), 2)
        self.assertEqual(stats["methods"], {"GET": 1, "POST": 1})

    def test_post_body_captured(self):
        reqs, _ = parse_requests(self.path)
        post = reqs[1]
        self.assertEqual(post.method, "POST")
        self.assertEqual(post.body, "login=bob&pwd=%3Cscript%3E")

    def test_get_has_no_body(self):
        reqs, stats = parse_requests(self.path)
        self.assertEqual(reqs[0].body, "")
        # 尾随空行不产生 phantom body
        self.assertEqual(stats["with_body"], 1)

    def test_get_with_body_not_swallowed(self):
        # PUT 请求行（镜像里 397 个 PUT 的形态）不能被吞进上一个请求的 body
        text = ATTACK_SAMPLE.replace(
            "User-Agent: test-agent",
            "User-Agent: test-agent\n\nPUT http://localhost:8080/x.jsp HTTP/1.1\nUser-Agent: put-agent",
        )
        fd, path = tempfile.mkstemp(suffix=".txt", text=True)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            reqs, stats = parse_requests(path)
            self.assertEqual(len(reqs), 3)
            self.assertEqual(stats["methods"], {"GET": 1, "PUT": 1, "POST": 1})
            self.assertEqual(reqs[1].method, "PUT")
        finally:
            os.unlink(path)

    def test_decoded_text_unescapes_payload(self):
        reqs, _ = parse_requests(self.path)
        self.assertIn("'; DROP TABLE x", reqs[0].decoded_text)
        self.assertIn("<script>", reqs[1].decoded_text)

    def test_no_version_line_counted(self):
        text = "GET http://x/y no-version\nHost: h\n\n"
        fd, path = tempfile.mkstemp(suffix=".txt", text=True)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            reqs, stats = parse_requests(path)
            self.assertEqual(stats["requests_without_version"], 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()