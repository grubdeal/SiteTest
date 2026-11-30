#!/usr/bin/env python3
"""
SiteTest (sitecheck.py) — interactive load-testing & WAF-detection tool
for a site you own. Works on Linux, Windows and macOS (pure Python).

Run with no arguments for the interactive mode:

    python3 sitecheck.py

It will ask you for:
  1) the URL of the site to test
  2) confirmation that you own / are authorized to test it
  3) how many requests to send
  4) how many requests at once (concurrency)
  5) an optional delay between requests

...and then, AS IT RUNS, prints one line per request showing exactly
where the request went and what status code came back, e.g.:

    [   1/500] GET https://example.com/  -> 200 OK        (87 ms)
    [   2/500] GET https://example.com/  -> 200 OK        (91 ms)
    [   3/500] GET https://example.com/  -> 503 ERROR      (4021 ms)

At the end it prints a summary (success/error rate, latency
percentiles) and offers to also run a WAF/firewall detection probe.

For scripted / non-interactive use, two subcommands are also available:

    python3 sitecheck.py count  <url> --count 500 --concurrency 20
    python3 sitecheck.py waf    <url>

See README.md for installation instructions on Linux / Windows / macOS.

SAFETY
------
Sending many requests very fast IS, functionally, a denial-of-service
test — that's the whole point (checking whether the site/firewall
holds up under load). Only ever point this at a site you own or are
explicitly authorized to test. The tool always runs from this single
machine (no botnet/distributed mode, no IP spoofing) and requires you
to confirm authorization before it sends a single request.
"""
import argparse
import asyncio
import json
import math
import re
import statistics
import sys
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

try:
    import aiohttp
except ImportError:
    sys.exit(
        "Missing dependency 'aiohttp'.\n"
        "Install it with:  pip install aiohttp   (or: pip3 install aiohttp)\n"
        "See README.md for OS-specific instructions."
    )

BANNER = r"""
===============================================================
  SiteTest — load test & WAF/firewall detection for YOUR site
===============================================================
"""

# Safety ceilings for the fully-automated / non-interactive subcommands.
# (Interactive mode warns instead of hard-blocking, since a human is
# actively driving it.)
SAFE_MAX_COUNT = 20000
SAFE_MAX_CONCURRENCY = 300


# --------------------------------------------------------------------------
# Authorization gate
# --------------------------------------------------------------------------
def confirm_authorization(target: str, yes_flag: bool) -> None:
    host = urlsplit(target).netloc or target
    if yes_flag:
        print(f"[ok] --yes-i-own-this passed: proceeding against {host}")
        return
    print("=" * 63)
    print(" AUTHORIZATION CHECK")
    print("=" * 63)
    print(f" Target: {target}")
    print(" This will send real traffic (potentially a lot of it) to")
    print(" this host. Only continue if you own this site/server, or")
    print(" hold explicit written authorization to load-test it.")
    print("=" * 63)
    try:
        answer = input(f'Type exactly "I OWN {host}" to continue: ').strip()
    except EOFError:
        answer = ""
    if answer != f"I OWN {host}":
        sys.exit("Confirmation not given — aborting, no traffic sent.")


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", raw):
        raw = "https://" + raw
    return raw


def ask_int(prompt: str, default: int) -> int:
    while True:
        raw = input(f"{prompt} [по умолчанию {default}]: ").strip()
        if raw == "":
            return default
        try:
            v = int(raw)
            if v <= 0:
                print("Нужно целое положительное число.")
                continue
            return v
        except ValueError:
            print("Нужно целое число.")


def ask_float(prompt: str, default: float) -> float:
    while True:
        raw = input(f"{prompt} [по умолчанию {default}]: ").strip()
        if raw == "":
            return default
        try:
            return float(raw)
        except ValueError:
            print("Нужно число.")


def ask_yes_no(prompt: str, default_no=True) -> bool:
    suffix = "[да/нет, по умолчанию нет]" if default_no else "[да/нет, по умолчанию да]"
    raw = input(f"{prompt} {suffix}: ").strip().lower()
    if raw == "":
        return not default_no
    return raw in ("д", "да", "y", "yes")


# --------------------------------------------------------------------------
# Shared result types
# --------------------------------------------------------------------------
@dataclass
class ReqResult:
    ok: bool
    status: int
    latency_ms: float
    error: str = ""
    label: str = ""


@dataclass
class Stats:
    results: list = field(default_factory=list)

    def add(self, r: ReqResult):
        self.results.append(r)

    def summary(self):
        n = len(self.results)
        if n == 0:
            return {"count": 0}
        latencies = sorted(r.latency_ms for r in self.results if r.ok)
        errors = [r for r in self.results if not r.ok]
        status_counts = {}
        for r in self.results:
            status_counts[r.status] = status_counts.get(r.status, 0) + 1

        def pct(p):
            if not latencies:
                return None
            k = max(0, min(len(latencies) - 1, math.ceil(p / 100 * len(latencies)) - 1))
            return round(latencies[k], 2)

        return {
            "count": n,
            "ok": n - len(errors),
            "errors": len(errors),
            "error_rate_pct": round(100 * len(errors) / n, 2),
            "status_counts": status_counts,
            "latency_ms": {
                "min": round(min(latencies), 2) if latencies else None,
                "p50": pct(50),
                "p90": pct(90),
                "p95": pct(95),
                "p99": pct(99),
                "max": round(max(latencies), 2) if latencies else None,
                "mean": round(statistics.mean(latencies), 2) if latencies else None,
            },
        }


async def do_request(session, method, url, timeout):
    start = time.monotonic()
    try:
        async with session.request(method, url, timeout=timeout) as resp:
            await resp.read()
            latency_ms = (time.monotonic() - start) * 1000
            return ReqResult(ok=resp.status < 500, status=resp.status, latency_ms=latency_ms)
    except asyncio.TimeoutError:
        return ReqResult(ok=False, status=0, latency_ms=(time.monotonic() - start) * 1000, error="timeout")
    except Exception as e:
        return ReqResult(ok=False, status=0, latency_ms=(time.monotonic() - start) * 1000, error=str(e))


# --------------------------------------------------------------------------
# COUNT-BASED LOAD TEST (prints every single request as it completes)
# --------------------------------------------------------------------------
async def run_load_test_count(url, total, concurrency, delay_ms, timeout_s, method="GET"):
    sem = asyncio.Semaphore(concurrency)
    stats = Stats()
    timeout = aiohttp.ClientTimeout(total=timeout_s)
    connector = aiohttp.TCPConnector(limit=concurrency + 5)
    done = 0
    width = len(str(total))

    async with aiohttp.ClientSession(connector=connector) as session:
        async def worker(i):
            nonlocal done
            async with sem:
                if delay_ms:
                    await asyncio.sleep(delay_ms / 1000)
                r = await do_request(session, method, url, timeout)
                stats.add(r)
                done += 1
                if r.status:
                    tag = f"{r.status} {'OK' if r.ok else 'ERROR'}"
                else:
                    tag = f"ERROR: {r.error}"
                print(f"[{done:>{width}}/{total}] {method} {url} -> {tag:<16} ({r.latency_ms:.0f} ms)")

        tasks = [asyncio.create_task(worker(i)) for i in range(total)]
        try:
            await asyncio.gather(*tasks)
        except KeyboardInterrupt:
            for t in tasks:
                t.cancel()
            raise
    return stats


def print_load_summary(summary):
    print("\n" + "=" * 63)
    print(" SUMMARY / ИТОГИ")
    print("=" * 63)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print("-" * 63)
    if summary.get("count", 0) == 0:
        print("Ни один запрос не выполнен — проверьте URL/сеть/таймаут.")
        return
    err = summary["error_rate_pct"]
    if err < 1:
        print(f"РЕЗУЛЬТАТ: сайт выдержал нагрузку хорошо (ошибок {err}%).")
    elif err < 10:
        print(f"РЕЗУЛЬТАТ: лёгкая деградация под нагрузкой (ошибок {err}%). "
              "Смотрите p95/p99 latency выше.")
    else:
        print(f"РЕЗУЛЬТАТ: сайт не выдержал нагрузку хорошо (ошибок {err}%). "
              "Стоит рассмотреть масштабирование/кэш/CDN/лимиты на edge.")
    print("=" * 63)


# --------------------------------------------------------------------------
# WAF DETECTION MODE
# --------------------------------------------------------------------------
WAF_PAYLOADS = [
    ("sqli_classic", "' OR '1'='1"),
    ("sqli_union", "1 UNION SELECT NULL,NULL,NULL--"),
    ("sqli_comment", "1; DROP TABLE users--"),
    ("xss_script", "<script>alert(1)</script>"),
    ("xss_img", "<img src=x onerror=alert(1)>"),
    ("path_traversal", "../../../../etc/passwd"),
    ("path_traversal_win", "..\\..\\..\\windows\\win.ini"),
    ("cmd_injection", ";cat /etc/passwd;"),
    ("cmd_injection2", "|whoami"),
    ("lfi_php_wrapper", "php://filter/convert.base64-encode/resource=index.php"),
    ("nosql_injection", '{"$ne": null}'),
    ("xxe_probe", "<!ENTITY xxe SYSTEM \"file:///etc/passwd\">"),
    ("log4shell_probe", "${jndi:ldap://example.invalid/a}"),
    ("ssti_probe", "{{7*7}}"),
    ("null_byte", "test%00.jpg"),
    ("long_string", "A" * 8000),
]

SUSPICIOUS_HEADERS = [
    ("User-Agent", "() { :; }; echo VULNERABLE"),
    ("X-Forwarded-For", "' OR '1'='1"),
    ("Referer", "<script>alert(1)</script>"),
]


async def waf_probe(url, timeout_s, delay_s):
    timeout = aiohttp.ClientTimeout(total=timeout_s)
    results = []
    async with aiohttp.ClientSession(timeout=timeout) as session:
        base = await do_request(session, "GET", url, timeout)
        results.append(("baseline_clean_request", base))
        print(f"  baseline               -> {base.status or ('ERR:' + base.error)}")
        await asyncio.sleep(delay_s)

        sep = "&" if "?" in url else "?"
        for name, payload in WAF_PAYLOADS:
            test_url = f"{url}{sep}q={payload}"
            r = await do_request(session, "GET", test_url, timeout)
            r.label = name
            results.append((name, r))
            print(f"  {name:<22} -> {r.status or ('ERR:' + r.error)}")
            await asyncio.sleep(delay_s)

        for header_name, header_val in SUSPICIOUS_HEADERS:
            start = time.monotonic()
            try:
                async with session.get(url, headers={header_name: header_val}, timeout=timeout) as resp:
                    await resp.read()
                    r = ReqResult(ok=resp.status < 500, status=resp.status,
                                  latency_ms=(time.monotonic() - start) * 1000,
                                  label=f"header_{header_name}")
            except Exception as e:
                r = ReqResult(ok=False, status=0, latency_ms=(time.monotonic() - start) * 1000,
                              error=str(e), label=f"header_{header_name}")
            results.append((f"header_{header_name}", r))
            print(f"  header_{header_name:<15} -> {r.status or ('ERR:' + r.error)}")
            await asyncio.sleep(delay_s)

        burst_results = await asyncio.gather(
            *[do_request(session, "GET", url, timeout) for _ in range(20)]
        )
        results.append(("burst_20_concurrent", burst_results))

    return results


def report_waf_results(results, baseline_status):
    print("\n" + "=" * 63)
    print(" WAF / FIREWALL DETECTION REPORT")
    print("=" * 63)
    blocked_codes = {403, 406, 429, 451, 503}
    print(f" Baseline (clean) request status: {baseline_status}\n")
    print(f" {'Test':<28} {'Status':<8} {'Verdict'}")
    print(" " + "-" * 55)
    blocked_count = 0
    total = 0
    for name, r in results:
        if name == "burst_20_concurrent":
            continue
        total += 1
        if r.status == 0:
            verdict = f"NO RESPONSE ({r.error}) — possibly blocked at network/WAF layer"
            blocked_count += 1
        elif r.status in blocked_codes and r.status != baseline_status:
            verdict = "BLOCKED by WAF/firewall"
            blocked_count += 1
        elif r.status == baseline_status:
            verdict = "passed through (same as baseline)"
        else:
            verdict = f"different response (status {r.status}) — investigate"
        print(f" {name:<28} {r.status!s:<8} {verdict}")

    for name, burst in results:
        if name == "burst_20_concurrent":
            codes = {}
            for r in burst:
                codes[r.status] = codes.get(r.status, 0) + 1
            print(f"\n Burst of 20 concurrent requests — status distribution: {codes}")
            if 429 in codes or 503 in codes:
                print("   -> rate limiting appears active.")
            else:
                print("   -> no rate-limiting observed on this small burst.")

    print("\n" + "-" * 63)
    if blocked_count == 0:
        print(" RESULT: None of the signature payloads were blocked.")
        print("         WAF/firewall does NOT appear to filter these common")
        print("         attack patterns (or there's no WAF on this endpoint).")
    elif blocked_count == total:
        print(" RESULT: All signature payloads were blocked. WAF appears")
        print("         active and effective against these common patterns.")
    else:
        print(f" RESULT: {blocked_count}/{total} signature payloads were blocked.")
        print("         WAF is active but may not cover every pattern tested.")
    print("=" * 63)


# --------------------------------------------------------------------------
# INTERACTIVE MODE
# --------------------------------------------------------------------------
def interactive_main():
    print(BANNER)
    raw_url = input("Введите URL сайта для проверки (например example.com): ").strip()
    if not raw_url:
        sys.exit("URL не указан — выход.")
    url = normalize_url(raw_url)
    print(f"-> проверяемый адрес: {url}\n")

    confirm_authorization(url, yes_flag=False)

    total = ask_int("Сколько запросов отправить", 100)
    concurrency = ask_int("Сколько запросов одновременно (concurrency)", 10)

    if total > 5000 or concurrency > 200:
        print("\n[!] Это довольно большая нагрузка.")
        if not ask_yes_no(f"Точно отправить {total} запросов с concurrency={concurrency}?", default_no=True):
            sys.exit("Отменено пользователем.")

    delay_ms = ask_float("Задержка между запросами в миллисекундах", 0)
    timeout_s = ask_float("Таймаут одного запроса в секундах", 10)

    print(f"\n[+] Отправляю {total} запросов на {url} (concurrency={concurrency})...\n")
    try:
        stats = asyncio.run(run_load_test_count(url, total, concurrency, delay_ms, timeout_s))
    except KeyboardInterrupt:
        print("\n[!] Прервано пользователем (Ctrl+C).")
        return

    print_load_summary(stats.summary())

    if ask_yes_no("\nЗапустить также проверку WAF/firewall (безопасные сигнатурные запросы)?", default_no=True):
        print(f"\n[+] Проверка WAF для {url} ...\n")
        results = asyncio.run(waf_probe(url, timeout_s, 0.3))
        report_waf_results(results, results[0][1].status)


# --------------------------------------------------------------------------
# NON-INTERACTIVE CLI (for scripts / CI)
# --------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(prog="sitecheck.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="mode", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("url", help="Target URL, e.g. https://example.com/")
    common.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default 10)")
    common.add_argument("--yes-i-own-this", action="store_true",
                         help="Skip the interactive authorization prompt (use in scripts/CI you control)")
    common.add_argument("--json", metavar="FILE", help="Write JSON results to FILE")
    common.add_argument("--force", action="store_true", help="Allow exceeding built-in safety ceilings")

    count_p = sub.add_parser("count", parents=[common], help="Send an exact number of requests, non-interactively")
    count_p.add_argument("--count", type=int, default=100, help="Total number of requests to send (default 100)")
    count_p.add_argument("--concurrency", type=int, default=10, help="Max concurrent requests (default 10)")
    count_p.add_argument("--delay-ms", type=float, default=0.0, help="Delay between requests in ms (default 0)")
    count_p.add_argument("--method", default="GET", help="HTTP method (default GET)")

    waf_p = sub.add_parser("waf", parents=[common], help="WAF/firewall detection probe")
    waf_p.add_argument("--delay", type=float, default=0.3, help="Delay between probe requests in seconds (default 0.3)")

    return p


def main():
    if len(sys.argv) == 1:
        interactive_main()
        return

    args = build_parser().parse_args()

    if args.mode == "count" and not args.force:
        if args.count > SAFE_MAX_COUNT:
            sys.exit(f"--count {args.count} exceeds safety ceiling {SAFE_MAX_COUNT}. Pass --force to override.")
        if args.concurrency > SAFE_MAX_CONCURRENCY:
            sys.exit(f"--concurrency {args.concurrency} exceeds safety ceiling {SAFE_MAX_CONCURRENCY}. Pass --force to override.")

    confirm_authorization(args.url, args.yes_i_own_this)

    if args.mode == "count":
        print(f"[+] Sending {args.count} requests to {args.url} (concurrency={args.concurrency})...\n")
        stats = asyncio.run(run_load_test_count(args.url, args.count, args.concurrency, args.delay_ms, args.timeout, args.method))
        summary = stats.summary()
        print_load_summary(summary)
        if args.json:
            with open(args.json, "w") as f:
                json.dump(summary, f, indent=2)
            print(f"\n[+] Summary written to {args.json}")

    elif args.mode == "waf":
        results = asyncio.run(waf_probe(args.url, args.timeout, args.delay))
        baseline_status = results[0][1].status
        report_waf_results(results, baseline_status)
        if args.json:
            serializable = []
            for name, r in results:
                if name == "burst_20_concurrent":
                    serializable.append({"test": name, "statuses": [x.status for x in r]})
                else:
                    serializable.append({"test": name, "status": r.status, "latency_ms": r.latency_ms, "error": r.error})
            with open(args.json, "w") as f:
                json.dump(serializable, f, indent=2)
            print(f"\n[+] Results written to {args.json}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nAborted by user.")
