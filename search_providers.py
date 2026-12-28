#!/usr/bin/env python3
"""Shared search-provider seam for the suite.

One search() fans a logical (Google-style) query to whichever provider's API key
is present, in preference order, with fallback when the preferred one is absent or
errors. This is the redundancy layer: lose SerpAPI, and Tavily (or Brave/DDG)
keeps the pipeline running, no code change, just a different key in the env.

Providers: SerpAPI (Google dorks, exact), Tavily (LLM-friendly fallback), Brave,
DuckDuckGo (keyless), SearXNG (basic hookup). No Google Custom Search (retiring),
no Bing.

Operators: SerpAPI and DuckDuckGo honor Google operators (site:, filetype:).
Tavily has no operators, so site: is mapped to include_domains and the rest is
kept as plain terms. Results normalize to {link, title, snippet}; callers scope-
filter by host as they already do, which also cleans Tavily's soft include_domains.

No hardcoded keys. Keys come from the environment:
  SERPAPI_KEY, TAVILY_API_KEY, BRAVE_API_KEY (or GSAW_BRAVE_KEY), SEARXNG_URL.

This file is vendored verbatim into each tool so every tool runs standalone.

Author: Fulcanelli Rosetta
License: GNU Affero General Public License v3.0 (AGPL-3.0). See LICENSE.
"""
from __future__ import annotations

import os
import re

try:
    import requests
except Exception:  # pragma: no cover - only needed for live calls
    requests = None
try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None

DEFAULT_ORDER = ("serpapi", "tavily", "brave", "duckduckgo", "searxng")


def _env(*names: str) -> str:
    for n in names:
        v = os.environ.get(n, "")
        if v:
            return v
    return ""


class ProviderConfig:
    """Which providers are usable and in what order. Keys default from the env."""

    def __init__(self, serpapi_key="", tavily_key="", brave_key="", searxng_url="",
                 proxy="", order=None):
        self.serpapi_key = serpapi_key or _env("SERPAPI_KEY", "GSAW_SERPAPI_KEY")
        self.tavily_key = tavily_key or _env("TAVILY_API_KEY")
        self.brave_key = brave_key or _env("BRAVE_API_KEY", "GSAW_BRAVE_KEY")
        self.searxng_url = searxng_url or _env("SEARXNG_URL", "GSAW_SEARXNG_URL")
        self.proxy = proxy
        self.order = tuple(order) if order else DEFAULT_ORDER

    def available(self) -> list[str]:
        """Providers with a usable key (DuckDuckGo is keyless), in preference order."""
        have = set()
        if self.serpapi_key:
            have.add("serpapi")
        if self.tavily_key:
            have.add("tavily")
        if self.brave_key:
            have.add("brave")
        have.add("duckduckgo")              # keyless, always a fallback
        if self.searxng_url:
            have.add("searxng")
        return [p for p in self.order if p in have]


def _proxies(cfg):
    return {"http": cfg.proxy, "https": cfg.proxy} if cfg.proxy else None


def _norm(link, title="", snippet="") -> dict:
    return {"link": (link or "").strip(), "title": (title or "").strip(),
            "snippet": (snippet or "").strip()}


_SITE_RE = re.compile(r"\bsite:(\S+)", re.I)


def tavily_translate(query: str) -> tuple[str, list[str]]:
    """Map a Google-style query to (tavily_query, include_domains). site: becomes
    include_domains; filetype:/inurl:/intitle:/ext: operators are reduced to terms
    since Tavily has no operator syntax."""
    domains = [d.strip('"').rstrip("/") for d in _SITE_RE.findall(query)]
    q = _SITE_RE.sub(" ", query)
    q = re.sub(r"\bfiletype:(\S+)", r"\1", q, flags=re.I)
    q = re.sub(r"\b(?:inurl|intitle|ext):", " ", q, flags=re.I)
    q = re.sub(r"\s+", " ", q).strip()
    return (q or query), domains


# --- providers: each returns (ok, results). ok=False means unavailable/errored
#     (caller falls back); ok=True with [] means it ran and found nothing (stop). -

def _serpapi(query, cfg, max_results):
    if not cfg.serpapi_key or requests is None:
        return False, []
    try:
        r = requests.get("https://serpapi.com/search.json",
                         params={"engine": "google", "q": query,
                                 "num": min(100, max_results),
                                 "api_key": cfg.serpapi_key, "output": "json"},
                         timeout=30, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[search] serpapi error: {e}")
        return False, []
    return True, [_norm(i.get("link"), i.get("title"), i.get("snippet"))
                  for i in data.get("organic_results", []) if i.get("link")]


def _tavily(query, cfg, max_results):
    if not cfg.tavily_key or requests is None:
        return False, []
    q, domains = tavily_translate(query)
    body = {"query": q, "search_depth": "basic",
            "max_results": max(5, min(max_results, 20)), "include_answer": False}
    if domains:
        body["include_domains"] = domains[:20]
    try:
        r = requests.post("https://api.tavily.com/search", json=body,
                          headers={"Content-Type": "application/json",
                                   "Authorization": f"Bearer {cfg.tavily_key}"},
                          timeout=30, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[search] tavily error: {e}")
        return False, []
    return True, [_norm(i.get("url"), i.get("title"), i.get("content"))
                  for i in data.get("results", []) if i.get("url")]


def _brave(query, cfg, max_results):
    if not cfg.brave_key or requests is None:
        return False, []
    try:
        r = requests.get("https://api.search.brave.com/res/v1/web/search",
                         headers={"Accept": "application/json",
                                  "X-Subscription-Token": cfg.brave_key},
                         params={"q": query, "count": min(20, max_results)},
                         timeout=20, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[search] brave error: {e}")
        return False, []
    return True, [_norm(i.get("url"), i.get("title"), i.get("description"))
                  for i in data.get("web", {}).get("results", []) if i.get("url")]


def _duckduckgo(query, cfg, max_results):
    if requests is None or BeautifulSoup is None:
        return False, []
    try:
        r = requests.post("https://html.duckduckgo.com/html/", data={"q": query},
                          headers={"User-Agent": "Mozilla/5.0"}, timeout=15,
                          proxies=_proxies(cfg))
        r.raise_for_status()
        soup = BeautifulSoup(r.text, "html.parser")
    except Exception as e:  # noqa: BLE001
        print(f"[search] duckduckgo error: {e}")
        return False, []
    out = []
    for div in soup.find_all("div", class_="result__body")[:max_results]:
        a = div.find("a", class_="result__a")
        if a and a.get("href"):
            out.append(_norm(a.get("href"), a.get_text(strip=True), ""))
    return True, out


def _searxng(query, cfg, max_results):
    # Basic hookup only (left thin on purpose; expand later).
    if not cfg.searxng_url or requests is None:
        return False, []
    try:
        r = requests.get(f"{cfg.searxng_url.rstrip('/')}/search",
                         params={"q": query, "format": "json"}, timeout=20,
                         proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[search] searxng error: {e}")
        return False, []
    return True, [_norm(i.get("url"), i.get("title"), i.get("content"))
                  for i in (data.get("results", []) or [])[:max_results] if i.get("url")]


_PROVIDERS = {"serpapi": _serpapi, "tavily": _tavily, "brave": _brave,
              "duckduckgo": _duckduckgo, "searxng": _searxng}


def search(query: str, cfg: ProviderConfig = None, max_results: int = 20,
           provider: str = "", on_call=None) -> list[dict]:
    """Run the query through the first usable provider (by key, in preference
    order). If that provider is unavailable or errors, fall back to the next; a
    provider that runs and legitimately finds nothing stops the chain (no needless
    fallback spend). Returns normalized {link,title,snippet} results.

    `provider` forces a single provider. `on_call(name, n)` fires after each real
    provider call, for credit-ledger metering.
    """
    cfg = cfg or ProviderConfig()
    order = [provider] if provider else cfg.available()
    for name in order:
        fn = _PROVIDERS.get(name)
        if fn is None:
            continue
        ok, results = fn(query, cfg, max_results)
        if ok:
            if on_call:
                on_call(name, 1)
            return results
    return []


def active_provider(cfg: ProviderConfig = None) -> str:
    """The provider that search() would use first, or '' if none."""
    cfg = cfg or ProviderConfig()
    avail = cfg.available()
    return avail[0] if avail else ""
