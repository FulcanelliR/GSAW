#!/usr/bin/env python3
"""
GSAW, Google Search Attack Weapon, document discovery and metadata/content recon.

Files only: GSAW finds exposed documents for a target by search-engine dorking,
downloads them, extracts their metadata, and scans their text for leaked intel.
The employee/email side is LinkThief's job, not GSAW's.

Lineage: g-findit (early 2025) -> GSAW 7.5 -> 10 -> 11 -> this rework. The dated,
provable core is unchanged in intent: the filetype list, the sensitive-dork list,
the multi-engine search, the download pipeline, and the exiftool metadata pass.

What this rework changes, deliberately:
  - No hardcoded keys. Every key comes from the environment or a CLI flag.
  - Dead backends dropped: Google Custom Search (retired 2027-01-01) and Bing
    (scraper dead since 2025). Search is SerpAPI-primary with DuckDuckGo, Brave
    and SearXNG as backups, all behind one pluggable seam.
  - Platform labelling is data-driven (platforms.json), not a hardcoded regex wall.
  - Content scan is catalog-driven (secret_patterns.json) and counts correctly.
    Detect-only: a found credential is never live-validated, and secret-kind
    matches are masked by default.

Discovery here is search-engine dorking only. In the Nigredo suite, crawl-based
discovery is delegated to FunnelWeb; GSAW does not crawl document portals.

Author: Fulcanelli Rosetta
License: GNU Affero General Public License v3.0 (AGPL-3.0). See LICENSE.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, fields
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse

try:
    import requests
except Exception:  # pragma: no cover - requests is required for live runs only
    requests = None
try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None
try:
    from pypdf import PdfReader
except Exception:
    PdfReader = None
try:
    from docx import Document
except Exception:
    Document = None
try:
    import openpyxl
except Exception:
    openpyxl = None
try:
    from pptx import Presentation
except Exception:
    Presentation = None
try:
    import olefile
except Exception:
    olefile = None

# Dated, provable core from the g-findit -> GSAW lineage.
FILETYPES = [
    "pdf", "docx", "txt", "xls", "xlsx", "ppt", "pptx", "csv", "doc", "odt", "rtf",
    "bak", "tar", "zip", "rar", "7z", "gz", "tgz", "old", "backup", "swp",
    "env", "config", "conf", "cfg", "ini", "yaml", "yml", "json", "xml",
    "sql", "db", "sqlite", "mdb", "accdb", "log",
    "key", "pem", "p12", "pfx", "asc", "gpg", "pgp", "cer", "crt",
    "properties", "htpasswd", "git",
]

SENSITIVE_DORKS = [
    'intitle:"index of" "parent directory"',
    'filetype:env "DB_PASSWORD"',
    'filetype:env "API_KEY"',
    'filetype:config "password"',
    'filetype:log "password" | "username"',
    'filetype:sql "INSERT INTO" "VALUES"',
    'filetype:json "api_key" | "apikey" | "api-key"',
    'ext:yml "password" | "passwd" | "pwd"',
    'inurl:backup | inurl:dump | inurl:old',
    'intitle:"index of" .git',
    'filetype:txt "BEGIN RSA PRIVATE KEY"',
    'filetype:pem "BEGIN"',
    '"-----BEGIN PRIVATE KEY-----"',
    'filetype:properties "password"',
    'filetype:xml "password" | "connectionString"',
]

_HERE = Path(__file__).resolve().parent


# --- Catalogs (data-driven) ---------------------------------------------------

def load_platforms(path: str | Path = "") -> dict:
    """Load the platform/CDN classifier catalog (platforms.json)."""
    p = Path(path) if path else _HERE / "platforms.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    return data.get("providers", data)


def load_secret_catalog(path: str | Path = "") -> dict:
    """Load the content-scan catalog (secret_patterns.json)."""
    p = Path(path) if path else _HERE / "secret_patterns.json"
    return json.loads(p.read_text(encoding="utf-8"))


def detect_platform(url: str, providers: dict) -> str:
    """Label the hosting platform for a URL from the data-driven catalog, or ''."""
    u = (url or "").lower()
    for name, patterns in providers.items():
        for pat in patterns:
            if re.search(pat, u, re.IGNORECASE):
                return name
    return ""


# --- Content scan (catalog-driven, counts correctly) --------------------------

def summarize(items, max_samples: int = 5) -> tuple[int, list[str]]:
    """De-duplicate ALL items first, then return (unique_count, first_samples).

    The lineage bug counted only up to max_samples; this dedupes the whole list
    before slicing, so the count is the true number of distinct items.
    """
    unique = list(dict.fromkeys(items))
    return len(unique), unique[:max_samples]


def mask(value: str) -> str:
    """Mask a sensitive value: keep a short head, hide the rest. Detect-only."""
    v = value or ""
    if len(v) <= 8:
        return v[:2] + "***"
    return f"{v[:4]}...{v[-2:]} (len {len(v)})"


def _decode(sample: bytes) -> str:
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return sample.decode(enc)
        except Exception:  # noqa: BLE001 - try the next candidate encoding
            continue
    return sample.decode("latin-1", errors="replace")


def scan_text(text: str, catalog: dict, max_samples: int = 5) -> dict:
    """Scan extracted document text against the catalog. Returns a structured dict
    plus a compact 'summary' string. osint-kind matches are shown as samples;
    secret-kind matches are masked. Detect-only: nothing is validated."""
    out: dict[str, object] = {}
    parts: list[str] = []
    for cat in catalog.get("categories", []):
        rx = re.compile(cat["regex"])
        hits = rx.findall(text)
        # findall may return tuples when the regex has groups; flatten to strings.
        flat = ["".join(h) if isinstance(h, tuple) else h for h in hits]
        count, samples = summarize(flat, max_samples)
        if not count:
            continue
        if cat.get("mask"):
            samples = [mask(s) for s in samples]
        out[cat["name"]] = {"count": count, "samples": samples, "kind": cat.get("kind", "osint")}
        parts.append(f"{cat['name']}={count}")
    lower = text.lower()
    kw = sorted({k for k in catalog.get("keywords", []) if k.lower() in lower})
    if kw:
        out["keywords"] = kw
        parts.append(f"keywords={len(kw)}")
    out["summary"] = "; ".join(parts)
    return out


# --- Metadata extraction (standard-library usage) -----------------------------

def _dt(v) -> str:
    if not v:
        return ""
    try:
        return v.isoformat()
    except Exception:
        return str(v)


def extract_pdf(content: bytes) -> dict:
    if PdfReader is None:
        raise RuntimeError("pypdf not installed")
    meta = PdfReader(BytesIO(content)).metadata or {}
    md = {str(k): ("" if v is None else str(v)) for k, v in dict(meta).items()}
    return {"Author": md.get("/Author", ""), "Creator": md.get("/Creator", ""),
            "CreatorTool": md.get("/Producer", ""), "Created": md.get("/CreationDate", ""),
            "Modified": md.get("/ModDate", "")}


def extract_docx(content: bytes) -> dict:
    if Document is None:
        raise RuntimeError("python-docx not installed")
    cp = Document(BytesIO(content)).core_properties
    return {"Author": cp.author or "", "LastModifiedBy": cp.last_modified_by or "",
            "Created": _dt(cp.created), "Modified": _dt(cp.modified)}


def extract_xlsx(content: bytes) -> dict:
    if openpyxl is None:
        raise RuntimeError("openpyxl not installed")
    p = openpyxl.load_workbook(BytesIO(content), read_only=True, data_only=True).properties
    return {"Author": p.creator or "", "LastModifiedBy": p.lastModifiedBy or "",
            "Created": _dt(p.created), "Modified": _dt(p.modified)}


def extract_pptx(content: bytes) -> dict:
    if Presentation is None:
        raise RuntimeError("python-pptx not installed")
    cp = Presentation(BytesIO(content)).core_properties
    return {"Author": cp.author or "", "LastModifiedBy": cp.last_modified_by or "",
            "Created": _dt(cp.created), "Modified": _dt(cp.modified)}


def extract_ole(content: bytes) -> dict:
    if olefile is None:
        raise RuntimeError("olefile not installed")
    ole = olefile.OleFileIO(BytesIO(content))
    meta = olefile.OleMetadata()
    meta.parse(ole)
    ole.close()
    return {"Author": meta.author or "", "LastModifiedBy": meta.last_saved_by or "",
            "CreatorTool": meta.creating_application or "", "Company": meta.company or "",
            "Created": _dt(getattr(meta, "create_time", None)),
            "Modified": _dt(getattr(meta, "last_saved_time", None))}


METADATA_EXTRACTORS = {
    "pdf": extract_pdf, "docx": extract_docx, "xlsx": extract_xlsx,
    "pptx": extract_pptx, "doc": extract_ole, "xls": extract_ole, "ppt": extract_ole,
}

CONTENT_TYPE_MAP = {
    "application/pdf": "pdf", "application/msword": "doc",
    "application/vnd.ms-excel": "xls", "application/vnd.ms-powerpoint": "ppt",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
    "text/csv": "csv", "text/plain": "txt",
}


def extract_text(content: bytes, ext: str) -> str:
    """Pull plain text from a document for the content scan. Returns '' when the
    type is unsupported or a parser is missing."""
    ext = (ext or "").lower()
    try:
        if ext in ("txt", "csv", "log", "json", "xml", "yml", "yaml", "ini",
                   "conf", "cfg", "env", "properties"):
            return _decode(content[:2_000_000])
        if ext == "pdf" and PdfReader is not None:
            reader = PdfReader(BytesIO(content))
            return "\n".join((pg.extract_text() or "") for pg in reader.pages[:50])
        if ext == "docx" and Document is not None:
            return "\n".join(p.text for p in Document(BytesIO(content)).paragraphs)
        if ext == "pptx" and Presentation is not None:
            prs = Presentation(BytesIO(content))
            return "\n".join(sh.text for sl in prs.slides for sh in sl.shapes
                             if hasattr(sh, "text"))
    except Exception:  # noqa: BLE001 - a parse failure is not fatal to the scan
        return ""
    return ""


# --- Search seam (pluggable; keys from env/flags only) ------------------------

@dataclass
class SearchConfig:
    serpapi_key: str = ""
    brave_key: str = ""
    searxng_url: str = ""
    engines: tuple = ("serpapi",)
    proxy: str = ""

    @classmethod
    def from_env(cls) -> "SearchConfig":
        return cls(
            serpapi_key=os.environ.get("GSAW_SERPAPI_KEY", ""),
            brave_key=os.environ.get("GSAW_BRAVE_KEY", ""),
            searxng_url=os.environ.get("GSAW_SEARXNG_URL", ""),
        )


def _proxies(cfg: SearchConfig):
    return {"http": cfg.proxy, "https": cfg.proxy} if cfg.proxy else None


def serpapi_search(query: str, cfg: SearchConfig, start: int = 0) -> list[str]:
    if not cfg.serpapi_key or requests is None:
        return []
    params = {"engine": "google", "q": query, "start": start, "num": 100,
              "api_key": cfg.serpapi_key, "output": "json"}
    try:
        r = requests.get("https://serpapi.com/search.json", params=params,
                         timeout=30, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[gsaw] serpapi error: {e}")
        return []
    return [i["link"] for i in data.get("organic_results", []) if i.get("link")]


def brave_search(query: str, cfg: SearchConfig, start: int = 0) -> list[str]:
    if not cfg.brave_key or requests is None:
        return []
    headers = {"Accept": "application/json", "X-Subscription-Token": cfg.brave_key}
    params = {"q": query, "count": 20, "offset": start // 20}
    try:
        r = requests.get("https://api.search.brave.com/res/v1/web/search",
                         headers=headers, params=params, timeout=20, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[gsaw] brave error: {e}")
        return []
    return [it.get("url") for it in data.get("web", {}).get("results", []) if it.get("url")]


def searxng_search(query: str, cfg: SearchConfig, start: int = 0) -> list[str]:
    if not cfg.searxng_url or requests is None:
        return []
    params = {"q": query, "format": "json", "pageno": (start // 10) + 1}
    try:
        r = requests.get(f"{cfg.searxng_url.rstrip('/')}/search", params=params,
                         timeout=20, proxies=_proxies(cfg))
        r.raise_for_status()
        data = r.json()
    except Exception as e:  # noqa: BLE001
        print(f"[gsaw] searxng error: {e}")
        return []
    return [it.get("url") for it in data.get("results", []) if it.get("url")]


def duckduckgo_search(query: str, cfg: SearchConfig, start: int = 0) -> list[str]:
    if requests is None or BeautifulSoup is None:
        return []
    try:
        r = requests.post("https://html.duckduckgo.com/html/", data={"q": query},
                          headers={"User-Agent": "Mozilla/5.0"}, timeout=15,
                          proxies=_proxies(cfg))
        r.raise_for_status()
        soup = BeautifulSoup(r.text, "html.parser")
    except Exception as e:  # noqa: BLE001
        print(f"[gsaw] duckduckgo error: {e}")
        return []
    out = []
    for a in soup.find_all("a", class_="result__a"):
        href = a.get("href")
        if href:
            out.append(href)
    return out


_ENGINES = {
    "serpapi": serpapi_search, "brave": brave_search,
    "searxng": searxng_search, "duckduckgo": duckduckgo_search,
}


def search(query: str, cfg: SearchConfig, start: int = 0) -> list[str]:
    """Run the query through each enabled engine; merged, de-duplicated, in order."""
    seen: set[str] = set()
    out: list[str] = []
    for name in cfg.engines:
        fn = _ENGINES.get(name)
        if fn is None:
            continue
        for link in fn(query, cfg, start):
            link = (link or "").strip()
            if link and link not in seen:
                seen.add(link)
                out.append(link)
    return out


# --- Scope + download ---------------------------------------------------------

def host_of(url: str) -> str:
    return urlparse(url).netloc.lower()


def derive_allowlist(urls, apex_domains) -> set[str]:
    """Evidence-based scope: the apex domain(s) plus every host the search engines
    already associate with site:<domain>. Factual, not a guess."""
    allow = {d.lower() for d in apex_domains}
    allow.update(host_of(u) for u in urls)
    return allow


def host_in_allowlist(url: str, allowlist: set[str]) -> bool:
    host = host_of(url)
    return any(host == a or host.endswith("." + a) for a in allowlist)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def download(url: str, cfg: SearchConfig, timeout: int = 60,
             max_bytes: int = 20_000_000, retries: int = 2) -> tuple[bytes, str]:
    """Fetch a URL. Returns (content, content_type). Retries once or twice on
    transient network errors; enforces a size cap by Content-Length and streaming."""
    if requests is None:
        raise RuntimeError("requests not installed")
    headers = {"User-Agent": "Mozilla/5.0 (compatible; GSAW/1.0)"}
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            with requests.get(url, headers=headers, timeout=(min(10, timeout), timeout),
                              stream=True, allow_redirects=True, proxies=_proxies(cfg)) as r:
                r.raise_for_status()
                ct = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
                cl = r.headers.get("Content-Length")
                if cl and cl.isdigit() and int(cl) > max_bytes:
                    raise ValueError(f"Content-Length {cl} exceeds max_bytes {max_bytes}")
                buf, total = BytesIO(), 0
                for chunk in r.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"exceeded max_bytes {max_bytes}")
                    buf.write(chunk)
                return buf.getvalue(), ct
        except Exception as e:  # noqa: BLE001 - retry transient, re-raise the rest
            last = e
            msg = str(e).lower()
            transient = any(s in msg for s in ("timeout", "timed out", "connection reset",
                                               "connection aborted", "503", "429", "temporarily"))
            if attempt < retries and transient:
                time.sleep(2 * (attempt + 1))
                continue
            raise
    raise last  # pragma: no cover


# --- Rows + run ---------------------------------------------------------------

@dataclass
class DocRow:
    URL: str
    FileType: str
    Platform: str = ""
    Author: str = ""
    LastModifiedBy: str = ""
    CreatorTool: str = ""
    Company: str = ""
    Created: str = ""
    Modified: str = ""
    SHA256: str = ""
    LocalPath: str = ""
    Sensitive: str = ""
    Findings: str = ""
    Error: str = ""


COLUMNS = [f.name for f in fields(DocRow)]


def guess_ext(url: str) -> str:
    _, ext = os.path.splitext(urlparse(url).path)
    return ext.lower().lstrip(".")


def write_csv(rows: list[DocRow], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: getattr(r, k) for k in COLUMNS})


def _safe_name(url: str) -> str:
    name = os.path.basename(urlparse(url).path) or "file"
    name = re.sub(r"[^\w.\-() ]+", "_", name).strip()
    return name or "file"


def search_all(query: str, cfg: SearchConfig, max_pages: int = 3,
               sleep_s: float = 1.0) -> list[str]:
    """Paginate a query across the enabled engines, stopping after two
    consecutive pages that add nothing new (the lineage's early-termination)."""
    seen: set[str] = set()
    out: list[str] = []
    empty = 0
    for page in range(max_pages):
        new = [u for u in search(query, cfg, start=page * 100) if u not in seen]
        if new:
            empty = 0
            for u in new:
                seen.add(u)
                out.append(u)
        else:
            empty += 1
            if empty >= 2:
                break
        time.sleep(sleep_s)
    return out


def _run_exiftool_batch(files_dir: Path, rows: list) -> None:
    """One exiftool pass over the saved folder. Fills metadata fields the native
    parsers leave blank and adds GPS/Manager/Software/DocumentID (and covers image
    and legacy types with no native extractor). No-op if exiftool isn't installed."""
    import shutil
    import subprocess
    import json as _json
    if not files_dir.is_dir():
        return
    if shutil.which("exiftool") is None:
        print("[gsaw] exiftool not installed; skipping GPS/XMP/legacy metadata augment")
        return
    by_path = {str(Path(r.LocalPath).resolve()): r for r in rows if getattr(r, "LocalPath", "")}
    if not by_path:
        return
    want = ["-Author", "-Creator", "-CreatorTool", "-Producer", "-Title",
            "-LastModifiedBy", "-Company", "-Manager", "-Software", "-DocumentID",
            "-CreateDate", "-ModifyDate", "-GPSLatitude", "-GPSLongitude", "-GPSPosition"]
    try:
        res = subprocess.run(["exiftool", "-json", "-r", *want, str(files_dir)],
                             capture_output=True, text=True, errors="replace", timeout=600)
    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"[gsaw] exiftool run failed: {e}")
        return
    try:
        meta = _json.loads(res.stdout or "[]")
    except ValueError:
        return
    fill = {"Author": "Author", "CreatorTool": "CreatorTool",
            "LastModifiedBy": "LastModifiedBy", "Company": "Company",
            "CreateDate": "Created", "ModifyDate": "Modified"}
    for m in meta:
        row = by_path.get(str(Path(m.get("SourceFile", "")).resolve()))
        if row is None:
            continue
        for ex_key, attr in fill.items():
            v = m.get(ex_key)
            if v and hasattr(row, attr) and not getattr(row, attr):
                setattr(row, attr, str(v))
        extras = [f"{k}={m[k]}" for k in ("GPSPosition", "Manager", "Software", "DocumentID")
                  if m.get(k)]
        if extras:
            row.Findings = (row.Findings + " | " if row.Findings else "") + "; ".join(extras)


def run(domain: str, cfg: SearchConfig, outdir, apex_domains=None,
        sensitive: bool = True, sleep_s: float = 1.0, max_pages: int = 3,
        save_files: bool = True) -> Path:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    providers = load_platforms()
    catalog = load_secret_catalog()
    apex_domains = apex_domains or [domain]
    safe = domain.replace("/", "_")
    files_dir = outdir / f"gsaw_{safe}_files"

    found: list[str] = []
    sensitive_map: dict[str, str] = {}
    for ext in FILETYPES:
        found += search_all(f"site:{domain} filetype:{ext}", cfg, max_pages, sleep_s)
    if sensitive:
        for dork in SENSITIVE_DORKS:
            for link in search_all(f"site:{domain} {dork}", cfg, max_pages, sleep_s):
                sensitive_map.setdefault(link, dork)
        found += list(sensitive_map)

    allowlist = derive_allowlist(found, apex_domains)
    uniq = list(dict.fromkeys(found))
    in_scope = [u for u in uniq if host_in_allowlist(u, allowlist)]
    out_of_scope = [u for u in uniq if u not in set(in_scope)]
    print(f"[gsaw] {len(in_scope)} in-scope document URLs "
          f"({len(out_of_scope)} out-of-scope logged for review)")

    (outdir / f"gsaw_{safe}_all-urls.txt").write_text(
        "\n".join(in_scope) + ("\n" if in_scope else ""), encoding="utf-8")
    sens_in = [u for u in in_scope if u in sensitive_map]
    if sens_in:
        (outdir / f"gsaw_{safe}_sensitive-urls.txt").write_text(
            "\n".join(f"{sensitive_map[u]} | {u}" for u in sens_in) + "\n", encoding="utf-8")
    if out_of_scope:
        (outdir / f"gsaw_{safe}_out-of-scope.txt").write_text(
            "\n".join(out_of_scope) + "\n", encoding="utf-8")

    rows: list[DocRow] = []
    for i, url in enumerate(in_scope, 1):
        print(f"[gsaw] ({i}/{len(in_scope)}) {url}")
        ext = guess_ext(url) or "unknown"
        row = DocRow(URL=url, FileType=ext, Platform=detect_platform(url, providers))
        if url in sensitive_map:
            row.Sensitive = f"dork:{sensitive_map[url][:40]}"
        try:
            content, ct = download(url, cfg)
            if ext not in METADATA_EXTRACTORS and ct in CONTENT_TYPE_MAP:
                ext = CONTENT_TYPE_MAP[ct]
                row.FileType = ext
            row.SHA256 = sha256_bytes(content)
            if save_files:
                dest_dir = files_dir / "sensitive" if row.Sensitive else files_dir
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / _safe_name(url)
                n = 1
                while dest.exists():
                    dest = dest_dir / f"{dest.stem}_{n}{dest.suffix}"
                    n += 1
                dest.write_bytes(content)
                row.LocalPath = str(dest)
            if ext in METADATA_EXTRACTORS:
                for k, v in METADATA_EXTRACTORS[ext](content).items():
                    if v and hasattr(row, k):
                        setattr(row, k, str(v))
            text = extract_text(content, ext)
            if text:
                row.Findings = scan_text(text, catalog).get("summary", "")
        except Exception as e:  # noqa: BLE001
            row.Error = str(e)
        rows.append(row)

    if save_files:
        _run_exiftool_batch(files_dir, rows)

    csv_path = outdir / f"gsaw_{safe}.csv"
    write_csv(rows, csv_path)
    n_sens = sum(1 for r in rows if r.Sensitive)
    n_find = sum(1 for r in rows if r.Findings)
    print(f"[gsaw] {len(rows)} docs | {n_sens} sensitive | {n_find} with findings "
          f"-> {csv_path}")
    return csv_path


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        description="GSAW, document discovery + metadata/content recon (files only; "
                    "authorized use).")
    p.add_argument("--domain", required=True, help="Target domain, e.g. example.com")
    p.add_argument("--out", default="./gsaw_out", help="Output directory.")
    p.add_argument("--engines", default="serpapi",
                   help="Comma list: serpapi,brave,searxng,duckduckgo (default serpapi).")
    p.add_argument("--serpapi-key", default="", help="Else GSAW_SERPAPI_KEY env.")
    p.add_argument("--brave-key", default="", help="Else GSAW_BRAVE_KEY env.")
    p.add_argument("--searxng-url", default="", help="Else GSAW_SEARXNG_URL env.")
    p.add_argument("--proxy", default="", help="Proxy URL for all requests.")
    p.add_argument("--max-pages", type=int, default=3,
                   help="Max result pages per query (early-stops on empties; default 3).")
    p.add_argument("--no-sensitive", action="store_true", help="Skip the dork pass.")
    p.add_argument("--no-save-files", action="store_true",
                   help="Do not save downloaded documents to disk (skips exiftool too).")
    args = p.parse_args(argv)

    cfg = SearchConfig.from_env()
    cfg.engines = tuple(e.strip() for e in args.engines.split(",") if e.strip())
    if args.serpapi_key:
        cfg.serpapi_key = args.serpapi_key
    if args.brave_key:
        cfg.brave_key = args.brave_key
    if args.searxng_url:
        cfg.searxng_url = args.searxng_url
    cfg.proxy = args.proxy

    if "serpapi" in cfg.engines and not cfg.serpapi_key:
        print("[gsaw] note: serpapi selected but no key (GSAW_SERPAPI_KEY); "
              "that engine will return nothing.")
    run(args.domain, cfg, args.out, sensitive=not args.no_sensitive,
        max_pages=args.max_pages, save_files=not args.no_save_files)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
