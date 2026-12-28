"""Offline tests for the shared provider seam. No network, no SearXNG instance,
no live keys. python -m unittest"""
import unittest

import search_providers as sp


class ConfigTests(unittest.TestCase):
    def test_available_reflects_keys_and_order(self):
        cfg = sp.ProviderConfig(serpapi_key="s", tavily_key="t")
        # duckduckgo is keyless so always present; brave/searxng absent
        self.assertEqual(cfg.available(), ["serpapi", "tavily", "duckduckgo"])
        self.assertEqual(sp.active_provider(cfg), "serpapi")

    def test_no_serpapi_promotes_tavily(self):
        cfg = sp.ProviderConfig(tavily_key="t", brave_key="b")
        self.assertEqual(cfg.active_provider() if hasattr(cfg, "active_provider")
                         else sp.active_provider(cfg), "tavily")

    def test_custom_order(self):
        cfg = sp.ProviderConfig(serpapi_key="s", tavily_key="t",
                                order=("tavily", "serpapi"))
        self.assertEqual(sp.active_provider(cfg), "tavily")

    def test_keyless_only_is_duckduckgo(self):
        cfg = sp.ProviderConfig()
        self.assertEqual(cfg.available(), ["duckduckgo"])


class TranslateTests(unittest.TestCase):
    def test_site_becomes_include_domains(self):
        q, domains = sp.tavily_translate('site:acme.com filetype:pdf "report"')
        self.assertEqual(domains, ["acme.com"])
        self.assertNotIn("site:", q)
        self.assertNotIn("filetype:", q)
        self.assertIn("pdf", q)
        self.assertIn('"report"', q)

    def test_no_operators_passthrough(self):
        q, domains = sp.tavily_translate('"Acme Corp" breach')
        self.assertEqual(domains, [])
        self.assertIn("Acme Corp", q)


class RoutingTests(unittest.TestCase):
    def _swap(self, mapping):
        self._orig = dict(sp._PROVIDERS)
        sp._PROVIDERS.update(mapping)

    def tearDown(self):
        if hasattr(self, "_orig"):
            sp._PROVIDERS.clear()
            sp._PROVIDERS.update(self._orig)

    def test_fallback_on_error_not_on_empty(self):
        calls = []
        self._swap({
            "serpapi": lambda q, c, n: (calls.append("serpapi"), (False, []))[1],
            "tavily": lambda q, c, n: (calls.append("tavily"), (True, [{"link": "u"}]))[1],
        })
        cfg = sp.ProviderConfig(serpapi_key="s", tavily_key="t",
                                order=("serpapi", "tavily"))
        metered = []
        out = sp.search("q", cfg, on_call=lambda name, k: metered.append(name))
        self.assertEqual(out, [{"link": "u"}])
        self.assertEqual(calls, ["serpapi", "tavily"])   # errored serpapi -> tavily
        self.assertEqual(metered, ["tavily"])            # only the real call metered

    def test_legit_empty_stops_chain(self):
        calls = []
        self._swap({
            "serpapi": lambda q, c, n: (calls.append("serpapi"), (True, []))[1],
            "tavily": lambda q, c, n: (calls.append("tavily"), (True, [{"link": "u"}]))[1],
        })
        cfg = sp.ProviderConfig(serpapi_key="s", tavily_key="t",
                                order=("serpapi", "tavily"))
        out = sp.search("q", cfg)
        self.assertEqual(out, [])            # serpapi ran fine but empty -> no fallback
        self.assertEqual(calls, ["serpapi"])

    def test_forced_provider(self):
        calls = []
        self._swap({"tavily": lambda q, c, n: (calls.append("tavily"), (True, [{"link": "u"}]))[1]})
        cfg = sp.ProviderConfig(serpapi_key="s", tavily_key="t")
        out = sp.search("q", cfg, provider="tavily")
        self.assertEqual((out, calls), ([{"link": "u"}], ["tavily"]))


if __name__ == "__main__":
    unittest.main()
