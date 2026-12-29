# GSAW

`nemini confidite`

**Google Search Attack Weapon - exposed-document discovery and metadata/content recon.**

GSAW finds a target's exposed documents through search-engine dorking, downloads them,
extracts their metadata, and scans their text for leaked intel (credentials, internal
hosts, UNC paths, API keys, emails). Files only; it is the document counterpart to a
name/email enumerator.

> **Authorized use only.** GSAW queries public search engines and downloads
> publicly-reachable documents for a target you are authorized to assess. It does not
> exploit anything. Review what it pulls before acting on it.

## How it works

The same shared provider seam (`oracle.py`) as the rest of the kit: **SerpAPI, Serper,
Firecrawl, TinyFish, Brave, Tavily, Exa, Parallel, DuckDuckGo, SearXNG**, keyed by the
environment with automatic fallback.

**Grouped filetype search (default).** Instead of one query per extension, GSAW groups
the extensions into OR'd buckets by volume - PDF on its own, then archives, configs,
databases, and keys/certs - cutting a run from roughly 63 provider calls to about 21.
PDFs (the common bulk) keep their own query so a rare `.bak` or `.key` is not crowded
out of a single capped result page. Pass `--per-extension` for the exhaustive
one-query-per-type sweep when credits are not a concern.

A separate sensitive-dork pass looks for directory listings, exposed `.env` / config /
log / sql files, private keys, and backup paths.

## Output (in `--out`)

- `gsaw_<domain>.csv` - one row per document: URL, filetype, platform, SHA-256,
  extracted metadata (author, software, GPS, etc. via exiftool when present), and a
  content-scan summary.
- `gsaw_<domain>_files/` - the downloaded documents (sensitive-dork hits in a
  `sensitive/` subfolder).
- `..._all-urls.txt`, `..._sensitive-urls.txt`, `..._out-of-scope.txt`,
  `..._redirect-review.txt` - in-scope, dork-flagged, out-of-scope, and off-domain
  redirect quarantine, each logged for the operator rather than silently dropped.

Scope is enforced by host: a link that redirects off the target domain is downloaded
into the review folder and logged, never added to scope or scanned.

## Install

```bash
pip install -r requirements.txt   # requests, beautifulsoup4
# optional: exiftool on PATH for GPS / XMP / legacy-type metadata
```

## Usage

```bash
export SERPAPI_KEY="your_key"        # or any supported provider key

python3 gsaw.py --domain full-lab.com --out ./gsaw_out

# exhaustive per-extension sweep (more provider calls):
python3 gsaw.py --domain full-lab.com --per-extension

# skip the sensitive-dork pass, or do not save files:
python3 gsaw.py --domain full-lab.com --no-sensitive --no-save-files
```

Key flags: `--domain` (required), `--out` (default `./gsaw_out`), `--engines`,
per-provider key flags (else env), `--proxy`, `--per-extension`, `--no-sensitive`,
`--no-save-files`.

## Known gaps and limitations

- **Public search only.** GSAW does not crawl document portals itself; that discovery is
  delegated to a crawler (FunnelWeb) when integrated into the larger pipeline.
- **Grouped search depends on the provider honoring operators.** True dork engines
  (SerpAPI/Serper/Brave/DuckDuckGo/SearXNG) honor `(filetype:a OR filetype:b)`; the
  semantic engines (Tavily/Exa/Parallel) largely ignore `filetype:`, so GSAW post-filters
  results by URL extension and coverage is looser there.
- **Metadata depth needs exiftool.** Without `exiftool` on PATH, only the native per-type
  extractors run (no GPS / XMP / legacy-type augmentation).
- **Content scan is pattern-based.** The leak scan is catalog-driven
  (`secret_patterns.json`) and substring-matching; it is best-effort triage, not an
  exhaustive or entropy-scored secret scanner.

## Tests

```bash
python3 -m unittest
```

Keys come from the environment only; none are stored in code.

**Author:** Fulcanelli Rosetta
**License:** GNU Affero General Public License v3.0 (AGPL-3.0). See `LICENSE`.
