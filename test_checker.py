import unittest
import checker


class TestChecker(unittest.TestCase):
    def test_normalize_formats(self):
        self.assertEqual(checker.normalize_proxy("1.2.3.4:8080"), "http://1.2.3.4:8080")
        self.assertEqual(checker.normalize_proxy("1.2.3.4:8080:usr:pwd"), "http://usr:pwd@1.2.3.4:8080")
        self.assertEqual(checker.normalize_proxy("socks5://1.2.3.4:1080"), "socks5://1.2.3.4:1080")
        self.assertEqual(checker.normalize_proxy("# comment"), "")

    def test_build_afhamx_proxy(self):
        u = checker.build_afhamx_proxy("key123", pool="resi", country="us", state="california", session="s1", hold="15m")
        self.assertEqual(u, "http://customer-resi-country-us-state-california-sessid_s1-hold15m:key123@direct.afhamxproxies.xyz:14680")
        s5 = checker.build_afhamx_proxy("key123", pool="dc", country="de", rotate=True, protocol="socks5")
        self.assertTrue(s5.startswith("socks5h://customer-dc-country-de-rotate:key123@"))

    def test_summarize_sticky_and_percentiles(self):
        rows = [
            {"alive": True, "status": 200, "ttfb_ms": 100, "total_ms": 120, "ip": "1.1.1.1", "country": "US"},
            {"alive": True, "status": 200, "ttfb_ms": 200, "total_ms": 240, "ip": "1.1.1.1", "country": "US"},
            {"alive": False, "status": 502, "error": "http_502"},
        ]
        rep = checker.summarize(rows, expect_sticky=True)
        self.assertEqual(rep["alive"], 2)
        self.assertEqual(rep["total"], 3)
        self.assertEqual(rep["unique_ips"], 1)
        self.assertTrue(rep["sticky_ok"])
        self.assertEqual(rep["ttfb_ms"]["p50"], 100)
        self.assertEqual(rep["ttfb_ms"]["max"], 200)


if __name__ == "__main__":
    unittest.main()
