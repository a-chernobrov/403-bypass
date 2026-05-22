#!/usr/bin/env python3
"""
403 Bypass Tool
Usage:
    python bypass.py -u urls.txt
    python bypass.py -u urls.txt -c config.yaml
    python bypass.py -u urls.txt --threads 50 --timeout 5
"""

import argparse
import json
import socket
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

import requests
import yaml
from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

try:
    from cdn_ranges import is_cdn_ip
except ImportError:
    def is_cdn_ip(_): return False

# ─────────────────────────────────────────────
#  Data structures
# ─────────────────────────────────────────────

@dataclass
class Result:
    original_url: str
    technique: str          # human-readable description of what was tried
    method: str
    request_url: str
    request_headers: dict
    status_code: int
    content_length: int
    bypassed: bool          # True = status changed from 403


@dataclass
class Config:
    threads: int = 20
    timeout: int = 10
    delay: float = 0

    cdn_filter_enabled: bool = True

    extra_ips: list = field(default_factory=list)
    resolve_from_input: bool = True
    max_ips_per_domain: int = 1
    max_total_ips: int = 20

    headers: list = field(default_factory=list)          # [{"name": str, "value": str}]
    path_variants: list = field(default_factory=list)    # [str with {{PATH}}]
    methods: list = field(default_factory=list)
    method_overrides_enabled: bool = True
    method_override_headers: list = field(default_factory=list)

    output_format: str = "both"
    output_file: str = "results"
    only_bypassed: bool = True
    show_progress: bool = True


# ─────────────────────────────────────────────
#  Config loading
# ─────────────────────────────────────────────

def load_config(path: str) -> Config:
    with open(path) as f:
        raw = yaml.safe_load(f)

    c = Config()
    c.threads = raw.get("threads", 20)
    c.timeout = raw.get("timeout", 10)
    c.delay = raw.get("delay", 0)

    cdn = raw.get("cdn_filter", {})
    c.cdn_filter_enabled = cdn.get("enabled", True)

    ip_src = raw.get("ip_sources", {})
    c.resolve_from_input = ip_src.get("resolve_from_input", True)
    c.extra_ips = ip_src.get("extra_ips", [])
    c.max_ips_per_domain = ip_src.get("max_ips_per_domain", 1)
    c.max_total_ips = ip_src.get("max_total_ips", 20)

    c.headers = raw.get("headers", [])
    c.path_variants = raw.get("path_variants", ["{{PATH}}"])
    c.methods = raw.get("methods", ["GET", "POST", "OPTIONS", "HEAD"])

    mo = raw.get("method_overrides", {})
    c.method_overrides_enabled = mo.get("enabled", True)
    c.method_override_headers = mo.get("headers", [])

    out = raw.get("output", {})
    c.output_format = out.get("format", "both")
    c.output_file = out.get("file", "results")
    c.only_bypassed = out.get("only_bypassed", True)
    c.show_progress = out.get("show_progress", True)

    return c


# ─────────────────────────────────────────────
#  URL / domain helpers
# ─────────────────────────────────────────────

def parse_urls(path: str) -> list[str]:
    urls = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                if not line.startswith("http"):
                    line = "https://" + line
                urls.append(line)
    return urls


def extract_domain(url: str) -> str:
    return urllib.parse.urlparse(url).hostname or ""


def resolve_domain(domain: str, limit: int = 1) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None)
        ips = list({i[4][0] for i in infos})
        return ips[:limit]
    except socket.gaierror:
        return []


def _is_ip(s: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def collect_ips(urls: list[str], cfg: Config) -> list[str]:
    """Resolve all domains, filter CDN, combine with extra IPs."""
    ips = list(cfg.extra_ips)

    origin_ips = []

    if cfg.resolve_from_input:
        all_hosts  = sorted({extract_domain(u) for u in urls if extract_domain(u)})
        direct_ips = [h for h in all_hosts if _is_ip(h)]
        domains    = [h for h in all_hosts if not _is_ip(h)]

        cdn_skipped = 0
        for ip in direct_ips:
            if cfg.cdn_filter_enabled and is_cdn_ip(ip):
                cdn_skipped += 1
            else:
                origin_ips.append(ip)
        if direct_ips:
            print(f"[*] {len(direct_ips)} direct IPs from URLs ({cdn_skipped} CDN filtered)")

        if domains:
            print(f"[*] Resolving {len(domains)} domains...")
            limit = cfg.max_ips_per_domain
            for domain in domains:
                resolved = resolve_domain(domain, limit=limit)
                for ip in resolved:
                    if cfg.cdn_filter_enabled and is_cdn_ip(ip):
                        cdn_skipped += 1
                    else:
                        origin_ips.append(ip)

    # extra_ips always first (never capped), origin_ips capped by remaining slots
    origin_cap = max(0, cfg.max_total_ips - len(ips))
    if len(origin_ips) > origin_cap:
        origin_ips = origin_ips[:origin_cap]

    # deduplicate, preserve order: extra_ips first, then origin
    seen = set()
    result = []
    for ip in ips + origin_ips:
        if ip not in seen:
            seen.add(ip)
            result.append(ip)

    print(f"[*] IP pool ({len(result)}): {result}\n")
    return result



# ─────────────────────────────────────────────
#  Task generation
# ─────────────────────────────────────────────

def build_tasks(url: str, cfg: Config, ips: list[str], subnet_map: dict = None) -> list[dict]:
    """
    Generate all (url, method, headers, description) combos for one URL.
    Header injection uses global IP pool — any IP from scope may be in target allow list.
    """
    parsed = urllib.parse.urlparse(url)
    original_path = parsed.path or "/"
    tasks = []

    def make_url(path_variant: str) -> str:
        base = original_path.lstrip("/")
        path = path_variant.replace("{{PATH^^}}", base.upper()).replace("{{PATH}}", base)
        if not path.startswith("/"):
            path = "/" + path
        return urllib.parse.urlunparse(parsed._replace(path=path))

    # ── 1. Header injection — all IPs from global pool ──
    for hdr in cfg.headers:
        for ip in ips:
            value = hdr["value"].replace("{{IP}}", ip)
            tasks.append({
                "url": url,
                "request_url": url,
                "method": "GET",
                "headers": {hdr["name"]: value},
                "technique": f"header:{hdr['name']}={value}",
            })

    # ── 2. Path variants ──
    for pv in cfg.path_variants:
        target_url = make_url(pv)
        tasks.append({
            "url": url,
            "request_url": target_url,
            "method": "GET",
            "headers": {},
            "technique": f"path:{pv}",
        })

    # ── 3. HTTP method switching ──
    for method in cfg.methods:
        if method == "GET":
            continue  # baseline already covered above
        tasks.append({
            "url": url,
            "request_url": url,
            "method": method,
            "headers": {},
            "technique": f"method:{method}",
        })

    # ── 4. Method override headers (sent with GET) ──
    if cfg.method_overrides_enabled:
        for mo in cfg.method_override_headers:
            tasks.append({
                "url": url,
                "request_url": url,
                "method": "GET",
                "headers": {mo["name"]: mo["value"]},
                "technique": f"method-override:{mo['name']}={mo['value']}",
            })

    return tasks


# ─────────────────────────────────────────────
#  Request execution
# ─────────────────────────────────────────────

SESSION = requests.Session()
SESSION.verify = False
SESSION.max_redirects = 3

BASE_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; SecurityResearch/1.0)",
    "Accept": "*/*",
}


def execute_task(task: dict, cfg: Config) -> Optional[Result]:
    if cfg.delay:
        time.sleep(cfg.delay)

    headers = {**BASE_HEADERS, **task["headers"]}

    try:
        resp = SESSION.request(
            method=task["method"],
            url=task["request_url"],
            headers=headers,
            timeout=cfg.timeout,
            allow_redirects=True,
        )
        status = resp.status_code
        content_length = len(resp.content)
        bypassed = status in (200, 201, 202, 204, 206, 301, 302, 303, 307, 308, 401, 404)

        return Result(
            original_url=task["url"],
            technique=task["technique"],
            method=task["method"],
            request_url=task["request_url"],
            request_headers=task["headers"],
            status_code=status,
            content_length=content_length,
            bypassed=bypassed,
        )
    except requests.exceptions.RequestException:
        return None


# ─────────────────────────────────────────────
#  Output
# ─────────────────────────────────────────────

RESET  = "\033[0m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"

STATUS_COLOR = {
    200: GREEN, 201: GREEN, 204: GREEN,
    301: YELLOW, 302: YELLOW, 307: YELLOW, 308: YELLOW,
    400: RED, 401: RED, 403: RED, 404: RED, 500: RED,
}


def color_status(code: int) -> str:
    c = STATUS_COLOR.get(code, CYAN)
    return f"{c}{code}{RESET}"


def print_result(r: Result):
    tag = f"{GREEN}[BYPASS]{RESET}" if r.bypassed else f"{RED}[403]{RESET}"
    hdr_str = ""
    if r.request_headers:
        hdr_str = " | " + ", ".join(f"{k}: {v}" for k, v in r.request_headers.items())
    print(f"{tag} {color_status(r.status_code)} {r.method:7s} {r.request_url}")
    print(f"       technique: {CYAN}{r.technique}{RESET}{hdr_str}")
    print(f"       content-length: {r.content_length}")


def save_results(results: list[Result], cfg: Config):
    bypassed = [r for r in results if r.bypassed]

    if cfg.output_format in ("json", "both"):
        out = []
        for r in (bypassed if cfg.only_bypassed else results):
            out.append({
                "original_url": r.original_url,
                "technique": r.technique,
                "method": r.method,
                "request_url": r.request_url,
                "request_headers": r.request_headers,
                "status_code": r.status_code,
                "content_length": r.content_length,
            })
        path = f"{cfg.output_file}.json"
        with open(path, "w") as f:
            json.dump(out, f, indent=2)
        print(f"\n[*] JSON → {path}")

    if cfg.output_format in ("txt", "both"):
        path = f"{cfg.output_file}.txt"
        with open(path, "w") as f:
            for r in (bypassed if cfg.only_bypassed else results):
                f.write(f"{r.status_code} {r.method} {r.request_url} [{r.technique}]\n")
        print(f"[*] TXT  → {path}")


# ─────────────────────────────────────────────
#  Main
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="403 Bypass Tool")
    parser.add_argument("-u", "--urls", help="File with URLs (one per line)")
    parser.add_argument("-U", "--url", help="Single URL to test")
    parser.add_argument("-c", "--config", default="config.yaml", help="Config file (default: config.yaml)")
    parser.add_argument("--threads", type=int, help="Override threads from config")
    parser.add_argument("--timeout", type=int, help="Override timeout from config")
    parser.add_argument("--all", action="store_true", help="Show all results, not just bypasses")
    parser.add_argument("--max-ips", type=int, dest="max_ips", help="Max IPs in pool (overrides config)")
    parser.add_argument("--header", type=str, help="Test only this header name (e.g. X-Forwarded-For)")
    parser.add_argument("--no-resolve", action="store_true", dest="no_resolve", help="Skip DNS resolution, use only extra_ips from config")
    parser.add_argument("--only-headers", action="store_true", dest="only_headers", help="Test only header injection, skip path variants and methods")
    parser.add_argument("--only-paths", action="store_true", dest="only_paths", help="Test only path variants, skip header injection")
    args = parser.parse_args()

    if not Path(args.config).exists():
        print(f"[!] Config not found: {args.config}")
        sys.exit(1)

    cfg = load_config(args.config)
    if args.threads:
        cfg.threads = args.threads
    if args.timeout:
        cfg.timeout = args.timeout
    if args.all:
        cfg.only_bypassed = False

    if args.url:
        urls = [args.url if args.url.startswith("http") else "https://" + args.url]
    elif args.urls:
        urls = parse_urls(args.urls)
    else:
        print("[!] Provide -u (file) or -U (single url)")
        sys.exit(1)
    if not urls:
        print("[!] No URLs loaded.")
        sys.exit(1)

    print(f"{BOLD}[*] Loaded {len(urls)} URLs{RESET}")
    if args.max_ips:
        cfg.max_total_ips = args.max_ips
    if args.header:
        cfg.headers = [h for h in cfg.headers if h['name'].lower() == args.header.lower()]
    if args.no_resolve:
        cfg.resolve_from_input = False
    if args.only_headers:
        cfg.path_variants = []
        cfg.methods = ["GET"]
        cfg.method_override_headers = []
    if args.only_paths:
        cfg.headers = []
        cfg.method_override_headers = []
    ips = collect_ips(urls, cfg)

    # Estimate task count without building full list
    sample_tasks = build_tasks(urls[0], cfg, ips)
    est_total = len(sample_tasks) * len(urls)
    print(f"[*] ~{est_total} total tasks | Threads: {cfg.threads}\n")

    results = []
    completed = 0
    bypassed_count = 0
    start = datetime.now()
    lock = __import__("threading").Lock()

    def process_url(url):
        """Process all tasks for a single URL, stop on first strong bypass."""
        nonlocal completed, bypassed_count
        tasks = build_tasks(url, cfg, ips)
        got_weak = False  # already logged a 404/401
        for task in tasks:
            r = execute_task(task, cfg)
            with lock:
                completed += 1
                if cfg.show_progress and completed % 100 == 0:
                    elapsed = (datetime.now() - start).seconds
                    pct = completed * 100 // est_total
                    print(f"\r  [{pct:3d}%] {completed}/{est_total} | {GREEN}{bypassed_count} bypasses{RESET} | {elapsed}s", end="", flush=True)
            if r and r.bypassed:
                strong = r.status_code in (200, 201, 202, 204, 206, 301, 302, 303, 307, 308)
                weak   = r.status_code in (401, 404)
                if strong:
                    with lock:
                        bypassed_count += 1
                        results.append(r)
                        print_result(r)
                    return  # definitive — stop
                if weak and not got_weak:
                    got_weak = True
                    with lock:
                        bypassed_count += 1
                        results.append(r)
                        print_result(r)
                # weak already seen — keep testing, skip output

    with ThreadPoolExecutor(max_workers=cfg.threads) as executor:
        futures = [executor.submit(process_url, url) for url in urls]
        for future in as_completed(futures):
            future.result()

    print()  # newline after progress

    elapsed = (datetime.now() - start).seconds
    print(f"\n{BOLD}[*] Done in {elapsed}s — {bypassed_count} bypasses found out of {len(results)} responses{RESET}")

    if results:
        save_results(results, cfg)


if __name__ == "__main__":
    main()