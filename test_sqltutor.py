#!/usr/bin/env python3
"""SQLTutor 自动化测试：漏洞版 / 安全版 / 字符型 / HTML 报告 / 安全边界。
运行：python3 -m unittest -v
"""
import threading, unittest

import demo_app
import sqltutor


class SQLTutorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = demo_app.make_server(port=0)  # 随机空闲端口
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def scan(self, path):
        # delay 用短一点，测试快；原理和默认 2s 一样
        return sqltutor.scan(self.url(path), delay=0.8)

    def test_numeric_vulnerable(self):
        r = self.scan("/search?id=1")
        self.assertGreaterEqual(r.score, 4)
        self.assertIn("高度疑似", r.verdict)
        # 数字型真假对比 + 时间探针都应命中
        self.assertGreater(r.steps[2].score, 0)
        self.assertGreater(r.steps[4].score, 0)

    def test_numeric_safe(self):
        r = self.scan("/safe?id=1")
        self.assertEqual(r.score, 0)
        self.assertIn("未发现", r.verdict)

    def test_string_vulnerable(self):
        r = self.scan("/search_name?name=keyboard")
        self.assertGreaterEqual(r.score, 4)
        self.assertIn("高度疑似", r.verdict)
        # 字符型真假对比（第4步）应命中，数字型（第3步）不应误报
        self.assertGreater(r.steps[3].score, 0)
        self.assertEqual(r.steps[2].score, 0)

    def test_string_safe(self):
        r = self.scan("/safe_name?name=keyboard")
        self.assertEqual(r.score, 0)
        self.assertIn("未发现", r.verdict)

    def test_html_report(self):
        r = self.scan("/search?id=1")
        page = sqltutor.render_html(r)
        for keyword in ("讲解报告", "为什么发这个请求", "预期", "实际", "小结论", "高度疑似"):
            self.assertIn(keyword, page)
        # 报告里不能有未转义的注入 payload 当标签
        self.assertNotIn("<script", page)

    def test_multi_param_vulnerable(self):
        results = sqltutor.scan_all(self.url("/search_multi?id=1&name=keyboard"), delay=0.8)
        self.assertEqual([r.param for r in results], ["id", "name"])
        for r in results:
            self.assertGreaterEqual(r.score, 4, r.param)
            self.assertIn("高度疑似", r.verdict)

    def test_multi_param_safe(self):
        results = sqltutor.scan_all(self.url("/safe_multi?id=1&name=keyboard"), delay=0.8)
        self.assertEqual([r.score for r in results], [0, 0])

    def test_multi_param_html_and_unknown(self):
        results = sqltutor.scan_all(self.url("/search_multi?id=1&name=keyboard"),
                                    params=["name"], delay=0.8)
        page = sqltutor.render_html_multi(results)
        self.assertIn("多参数讲解报告", page)
        self.assertIn("name=keyboard", page)
        with self.assertRaises(ValueError):
            sqltutor.scan_all(self.url("/search?id=1"), params=["nope"])

    def test_post_form_vulnerable_and_safe(self):
        r = sqltutor.scan_post(self.url("/search_post"), {"id": "1"}, delay=0.8)
        self.assertGreaterEqual(r.score, 4)
        r = sqltutor.scan_post(self.url("/safe_post"), {"id": "1"}, delay=0.8)
        self.assertEqual(r.score, 0)

    def test_post_json_vulnerable_and_safe(self):
        r = sqltutor.scan_post(self.url("/search_json"), {"name": "keyboard"},
                               json_mode=True, delay=0.8)
        self.assertGreaterEqual(r.score, 4)
        self.assertGreater(r.steps[3].score, 0)  # 字符型真假对比命中
        r = sqltutor.scan_post(self.url("/safe_json"), {"name": "keyboard"},
                               json_mode=True, delay=0.8)
        self.assertEqual(r.score, 0)

    def test_post_unknown_param(self):
        with self.assertRaises(ValueError):
            sqltutor.scan_post(self.url("/search_post"), {"id": "1"}, param="nope")
        with self.assertRaises(ValueError):
            sqltutor.scan_post(self.url("/search_post"), {})

    def test_classify_db_error(self):
        cases = {
            "You have an error in your SQL syntax; check the manual": "MySQL",
            "Warning: pg_query(): Query failed": "PostgreSQL",
            "sqlite3.OperationalError: unrecognized token": "SQLite",
            "ORA-01756: quoted string not properly terminated": "Oracle",
            "Unclosed quotation mark after the character string": "SQL Server",
        }
        for body, db in cases.items():
            got = sqltutor.classify_db_error(body)
            self.assertIsNotNone(got, body)
            self.assertEqual(got[0], db)
            self.assertIn(db, got[2])  # 讲解里要讲清是哪种库
        # 普通页面/笼统 error 不算数据库报错，避免误报
        self.assertIsNone(sqltutor.classify_db_error("error: page not found"))
        self.assertIsNone(sqltutor.classify_db_error("keyboard 199 元"))

    def test_quote_probe_explains_db_type(self):
        r = self.scan("/search_name?name=keyboard")
        self.assertIn("SQLite", r.steps[1].actual)
        self.assertGreater(r.steps[1].score, 0)

    def test_cookie_vulnerable_and_safe(self):
        r = sqltutor.scan_cookie(self.url("/search_cookie"), "id=1; theme=dark", delay=0.8)
        self.assertGreaterEqual(r.score, 4)
        self.assertEqual(r.param, "Cookie:id")
        r = sqltutor.scan_cookie(self.url("/safe_cookie"), "id=1", delay=0.8)
        self.assertEqual(r.score, 0)
        with self.assertRaises(ValueError):
            sqltutor.scan_cookie(self.url("/search_cookie"), "id=1", param="nope")
        with self.assertRaises(ValueError):
            sqltutor.parse_cookies("no-equals-sign")

    def test_header_vulnerable_and_safe(self):
        r = sqltutor.scan_header(self.url("/search_header"), {"X-User-Id": "1"}, delay=0.8)
        self.assertGreaterEqual(r.score, 4)
        self.assertEqual(r.param, "Header:X-User-Id")
        r = sqltutor.scan_header(self.url("/safe_header"), {"X-User-Id": "1"}, delay=0.8)
        self.assertEqual(r.score, 0)
        with self.assertRaises(ValueError):
            sqltutor.scan_header(self.url("/search_header"), {})

    def test_markdown_report(self):
        r = self.scan("/search?id=1")
        page = sqltutor.render_markdown(r)
        for keyword in ("# SQLTutor 讲解报告", "为什么发这个请求", "高度疑似",
                        "参数化查询", "不提取数据"):
            self.assertIn(keyword, page)
        # 多参数版顶部要有总览表
        results = sqltutor.scan_all(self.url("/safe_multi?id=1&name=keyboard"),
                                    delay=0.8)
        multi = sqltutor.render_markdown_multi(results)
        self.assertIn("多参数讲解报告", multi)
        self.assertIn("| `id=1` | 0 |", multi)
        # 表格转义：竖线不能把表格撑坏
        self.assertEqual(sqltutor._md_cell("a|b\nc"), "a\\|b c")

    def test_web_ui_home_and_scan(self):
        home = sqltutor.render_home()
        self.assertIn("SQLTutor 网页版", home)
        self.assertIn('action="/scan"', home)
        # 错误提示要转义，不能把输入当标签塞进页面
        self.assertNotIn("<script>", sqltutor.render_home("<script>alert(1)</script>"))
        page = sqltutor.web_scan(self.url("/search?id=1"), delay=0.8)
        self.assertIn("讲解报告", page)
        self.assertIn("高度疑似", page)
        # 网页版只许本机：非本机目标直接拒绝，不提供授权开关
        with self.assertRaises(ValueError):
            sqltutor.web_scan("http://example.com/search?id=1")

    def test_localhost_guard(self):
        with self.assertRaises(ValueError):
            sqltutor.validate_target("http://example.com/search?id=1")
        # 显式声明授权后才放行校验（这里只测校验逻辑，不真发请求）
        sqltutor.validate_target("http://example.com/search?id=1", own=True)
        with self.assertRaises(ValueError):
            sqltutor.validate_target("http://127.0.0.1:8765/search")


if __name__ == "__main__":
    unittest.main()
