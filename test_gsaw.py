"""Offline tests for GSAW. No network, no live keys. Run: python -m unittest"""
import unittest

import gsaw


class SummarizeTests(unittest.TestCase):
    def test_counts_all_unique_then_slices(self):
        items = ["a", "b", "c", "d", "e", "f", "g", "a"]  # 7 unique, one dup
        count, samples = gsaw.summarize(items, max_samples=5)
        self.assertEqual(count, 7)          # the lineage bug reported 5 here
        self.assertEqual(samples, ["a", "b", "c", "d", "e"])

    def test_mask_hides_value(self):
        self.assertIn("...", gsaw.mask("AKIAIOSFODNN7EXAMPLE"))
        self.assertNotIn("IOSFODNN7", gsaw.mask("AKIAIOSFODNN7EXAMPLE"))


class CatalogTests(unittest.TestCase):
    def test_catalogs_load(self):
        self.assertGreater(len(gsaw.load_platforms()), 10)
        self.assertGreater(len(gsaw.load_secret_catalog()["categories"]), 5)

    def test_detect_platform(self):
        self.assertEqual(
            gsaw.detect_platform("https://acme.s3.amazonaws.com/x.pdf",
                                 gsaw.load_platforms()), "AWS S3")
        self.assertEqual(
            gsaw.detect_platform("https://d123.cloudfront.net/x.pdf",
                                 gsaw.load_platforms()), "AWS CloudFront")
        self.assertEqual(
            gsaw.detect_platform("https://example.com/x.pdf",
                                 gsaw.load_platforms()), "")


class ScanTests(unittest.TestCase):
    def test_scan_finds_osint_and_masks_secrets(self):
        cat = gsaw.load_secret_catalog()
        text = ("contact a.b@corp.example.com and the box CORP\\jdoe at "
                "10.0.0.5 using key AKIAIOSFODNN7EXAMPLE. The password is hunter2. "
                "share: \\\\fileserver\\share\\q.docx")
        res = gsaw.scan_text(text, cat)
        self.assertEqual(res["email"]["count"], 1)
        self.assertEqual(res["private_ipv4"]["count"], 1)
        self.assertEqual(res["ad_user"]["count"], 1)
        self.assertEqual(res["aws_access_key"]["count"], 1)
        # secret-kind is masked; raw value must not appear
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", str(res["aws_access_key"]["samples"]))
        self.assertIn("password", res["keywords"])

    def test_extract_text_plaintext(self):
        self.assertIn("hello", gsaw.extract_text(b"hello world", "txt"))


class CoreTests(unittest.TestCase):
    def test_lineage_lists_present(self):
        self.assertIn("pdf", gsaw.FILETYPES)
        self.assertTrue(any("index of" in d for d in gsaw.SENSITIVE_DORKS))

    def test_scope_allowlist(self):
        urls = ["https://docs.example.com/a.pdf", "https://evil.test/b.pdf"]
        allow = gsaw.derive_allowlist(urls, ["example.com"])
        self.assertTrue(gsaw.host_in_allowlist("https://docs.example.com/a.pdf", allow))
        self.assertTrue(gsaw.host_in_allowlist("https://example.com/c.pdf", allow))

    def test_search_seam_no_keys_is_offline_empty(self):
        cfg = gsaw.SearchConfig(engines=("serpapi", "brave", "searxng"))
        self.assertEqual(gsaw.search("site:x filetype:pdf", cfg), [])

    def test_guess_ext(self):
        self.assertEqual(gsaw.guess_ext("https://x/a/b.PDF?z=1"), "pdf")

    def test_localpath_is_a_column(self):
        self.assertIn("LocalPath", gsaw.COLUMNS)


class SearchAllTests(unittest.TestCase):
    def test_dedups_and_early_stops(self):
        pages = {0: ["a", "b"], 100: ["b"]}  # 200+ -> [] (two empties -> stop)
        calls = {"n": 0}

        def fake(query, cfg, start=0):
            calls["n"] += 1
            return pages.get(start, [])

        orig = gsaw.search
        gsaw.search = fake
        try:
            out = gsaw.search_all("q", gsaw.SearchConfig(), max_pages=5, sleep_s=0)
        finally:
            gsaw.search = orig
        self.assertEqual(out, ["a", "b"])   # dup page then empty, no over-collect
        self.assertEqual(calls["n"], 3)     # stopped after 2 consecutive empties


if __name__ == "__main__":
    unittest.main()
