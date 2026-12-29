"""Offline tests for GSAW. No network, no live keys. Run: python -m unittest"""
import unittest

import gsaw
import search_providers as sp


class SummarizeTests(unittest.TestCase):
    def test_counts_all_unique_then_slices(self):
        items = ["a", "b", "c", "d", "e", "f", "g", "a"]  # 7 unique, one dup
        count, samples = gsaw.reduce(items, max_samples=5)
        self.assertEqual(count, 7)          # the lineage bug reported 5 here
        self.assertEqual(samples, ["a", "b", "c", "d", "e"])

    def test_mask_hides_value(self):
        self.assertIn("...", gsaw.veil("AKIAIOSFODNN7EXAMPLE"))
        self.assertNotIn("IOSFODNN7", gsaw.veil("AKIAIOSFODNN7EXAMPLE"))


class CatalogTests(unittest.TestCase):
    def test_catalogs_load(self):
        self.assertGreater(len(gsaw.imbibe_platforms()), 10)
        self.assertGreater(len(gsaw.imbibe_catalog()["categories"]), 5)

    def test_detect_platform(self):
        self.assertEqual(
            gsaw.augur_platform("https://acme.s3.amazonaws.com/x.pdf",
                                 gsaw.imbibe_platforms()), "AWS S3")
        self.assertEqual(
            gsaw.augur_platform("https://d123.cloudfront.net/x.pdf",
                                 gsaw.imbibe_platforms()), "AWS CloudFront")
        self.assertEqual(
            gsaw.augur_platform("https://example.com/x.pdf",
                                 gsaw.imbibe_platforms()), "")


class FiletypeGroupingTests(unittest.TestCase):
    def test_buckets_cover_filetypes_exactly(self):
        import itertools
        u = list(itertools.chain.from_iterable(gsaw.FILETYPE_GROUPS.values()))
        self.assertEqual(sorted(u), sorted(set(u)))        # no ext in two buckets
        self.assertEqual(set(u), set(gsaw.FILETYPES))      # no omission / extra

    def test_grouped_cuts_calls(self):
        g = gsaw._filetype_queries("example.com", grouped=True)
        pe = gsaw._filetype_queries("example.com", grouped=False)
        self.assertEqual(len(g), len(gsaw.FILETYPE_GROUPS))  # one query per bucket
        self.assertEqual(len(pe), len(gsaw.FILETYPES))       # one per extension
        self.assertLess(len(g), len(pe))

    def test_query_shapes(self):
        g = gsaw._filetype_queries("example.com", grouped=True)
        self.assertEqual(g[0], "site:example.com filetype:pdf")   # PDF rides solo
        ored = [q for q in g if " OR " in q]
        self.assertTrue(ored and all(q.startswith("site:example.com (filetype:")
                                     for q in ored))


class ScanTests(unittest.TestCase):
    def test_scan_finds_osint_and_masks_secrets(self):
        cat = gsaw.imbibe_catalog()
        text = ("contact a.b@corp.example.com and the box CORP\\jdoe at "
                "10.0.0.5 using key AKIAIOSFODNN7EXAMPLE. The password is hunter2. "
                "share: \\\\fileserver\\share\\q.docx")
        res = gsaw.sift_text(text, cat)
        self.assertEqual(res["email"]["count"], 1)
        self.assertEqual(res["private_ipv4"]["count"], 1)
        self.assertEqual(res["ad_user"]["count"], 1)
        self.assertEqual(res["aws_access_key"]["count"], 1)
        # secret-kind is masked; raw value must not appear
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", str(res["aws_access_key"]["samples"]))
        self.assertIn("password", res["keywords"])

    def test_extract_text_plaintext(self):
        self.assertIn("hello", gsaw.distill_text(b"hello world", "txt"))


class CoreTests(unittest.TestCase):
    def test_lineage_lists_present(self):
        self.assertIn("pdf", gsaw.FILETYPES)
        self.assertTrue(any("index of" in d for d in gsaw.SENSITIVE_DORKS))

    def test_scope_allowlist(self):
        urls = ["https://docs.example.com/a.pdf", "https://evil.test/b.pdf"]
        allow = gsaw.distill_allowlist(urls, ["example.com"])
        # scope is the target apex only; a result host never widens it
        self.assertEqual(allow, {"example.com"})
        # target domain and its subdomains are in scope
        self.assertTrue(gsaw.within_allowlist("https://docs.example.com/a.pdf", allow))
        self.assertTrue(gsaw.within_allowlist("https://example.com/c.pdf", allow))
        # an off-domain result host is rejected (the bug this guards against)
        self.assertFalse(gsaw.within_allowlist("https://evil.test/b.pdf", allow))
        # a look-alike suffix must not pass (notexample.com != example.com)
        self.assertFalse(gsaw.within_allowlist("https://notexample.com/d.pdf", allow))

    def test_search_seam_no_keys_is_offline_empty(self):
        # order limited to a provider with no key -> nothing available, offline []
        cfg = sp.ProviderConfig(order=("serpapi",))
        self.assertEqual(gsaw.divine_all("site:x filetype:pdf", cfg), [])

    def test_guess_ext(self):
        self.assertEqual(gsaw.augur_ext("https://x/a/b.PDF?z=1"), "pdf")

    def test_localpath_is_a_column(self):
        self.assertIn("LocalPath", gsaw.COLUMNS)


class SearchAllTests(unittest.TestCase):
    def test_search_all_maps_and_dedups_links(self):
        orig = sp.search
        sp.search = lambda q, cfg=None, max_results=20: [
            {"link": "https://x/a"}, {"link": "https://x/a"}, {"link": "https://x/b"}]
        try:
            out = gsaw.divine_all("q", sp.ProviderConfig())
        finally:
            sp.search = orig
        self.assertEqual(out, ["https://x/a", "https://x/b"])


class RedirectTests(unittest.TestCase):
    def test_offdomain_redirect_is_quarantined(self):
        import tempfile
        from pathlib import Path
        orig_search = gsaw.divine_all
        orig_dl = gsaw.glean_download
        try:
            gsaw.divine_all = (
                lambda q, cfg:
                ["https://example.com/stay.pdf", "https://example.com/go.pdf"]
                if "filetype:pdf" in q else [])

            def fake_dl(url, cfg, **kw):
                if url.endswith("go.pdf"):
                    return (b"%PDF go", "application/pdf",
                            "https://offsite.net/go.pdf")   # redirected off-domain
                return (b"%PDF stay", "application/pdf", url)  # stays in scope
            gsaw.glean_download = fake_dl
            with tempfile.TemporaryDirectory() as d:
                gsaw.calcine("example.com", None, d, apex_domains=["example.com"],
                         sensitive=False, save_files=True)
                review = Path(d) / "gsaw_example.com_review"
                files = Path(d) / "gsaw_example.com_files"
                rv = Path(d) / "gsaw_example.com_redirect-review.txt"
                review_files = [p for p in review.rglob("*") if p.is_file()] \
                    if review.is_dir() else []
                files_files = [p for p in files.rglob("*") if p.is_file()] \
                    if files.is_dir() else []
                # one file quarantined for review, one kept in scope
                self.assertEqual(len(review_files), 1)
                self.assertEqual(len(files_files), 1)
                self.assertTrue(rv.is_file())
                txt = rv.read_text()
                self.assertIn("offsite.net", txt)
                self.assertIn("https://example.com/go.pdf", txt)
        finally:
            gsaw.divine_all = orig_search
            gsaw.glean_download = orig_dl


if __name__ == "__main__":
    unittest.main()
