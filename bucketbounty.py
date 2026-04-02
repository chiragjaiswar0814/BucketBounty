from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse

import requests
from rich.console import Console


DEFAULT_TIMEOUT_SECONDS = 10
DEFAULT_WORKERS = 25
USER_AGENT = "BucketBounty/1.0 (+https://github.com/)"


@dataclass(frozen=True)
class ScanResult:
    target: str
    url: str
    vulnerable: bool
    error: str | None = None


def _iter_targets_from_file(path: str) -> list[str]:
    with open(path, "r", encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip() and not line.lstrip().startswith("#")]


def _iter_targets_from_stdin() -> list[str]:
    data = sys.stdin.read().splitlines()
    return [line.strip() for line in data if line.strip() and not line.lstrip().startswith("#")]


def _normalize_target(raw: str) -> tuple[str, str]:
    raw = raw.strip()

    if not raw:
        raise ValueError("empty target")

    if "://" not in raw:
        url = f"https://{raw}"
    else:
        url = raw

    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError(f"invalid target: {raw}")

    return raw, url


def _domain_from_target(raw: str) -> str:
    candidate = raw.strip()
    if not candidate:
        return ""
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    parsed = urlparse(candidate)
    return parsed.netloc


def _fetch(url: str, timeout_seconds: int, verify_tls: bool) -> requests.Response:
    return requests.get(
        url,
        timeout=timeout_seconds,
        allow_redirects=True,
        headers={"User-Agent": USER_AGENT},
        verify=verify_tls,
    )


def scan_one(raw_target: str, timeout_seconds: int, verify_tls: bool) -> ScanResult:
    try:
        target, url = _normalize_target(raw_target)
    except ValueError as e:
        return ScanResult(target=raw_target, url=raw_target, vulnerable=False, error=str(e))

    try:
        resp = _fetch(url, timeout_seconds=timeout_seconds, verify_tls=verify_tls)
        text = resp.text or ""
        vulnerable = "NoSuchBucket" in text
        return ScanResult(target=target, url=str(resp.url), vulnerable=vulnerable)
    except requests.RequestException as e:
        return ScanResult(target=target, url=url, vulnerable=False, error=str(e))


def _load_targets(list_path: str | None) -> list[str]:
    if list_path:
        return _iter_targets_from_file(list_path)

    if sys.stdin is None or sys.stdin.isatty():
        raise SystemExit("No --list provided and no stdin data. Example: cat subs.txt | python bucketbounty.py")

    return _iter_targets_from_stdin()


def _write_results(path: str, vulnerable_targets: Iterable[str]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for t in vulnerable_targets:
            f.write(t + "\n")


def _dedupe_preserve_order(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for i in items:
        if i and i not in seen:
            out.append(i)
            seen.add(i)
    return out


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="bucketbounty",
        description="Find likely S3 bucket subdomain takeovers by spotting NoSuchBucket in HTTP responses.",
    )
    p.add_argument("--list", dest="list_path", help="Path to a newline-delimited list of targets (URLs or hostnames)")
    p.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="Number of concurrent workers")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Request timeout in seconds")
    p.add_argument(
        "--no-verify-tls",
        action="store_true",
        help="Disable TLS verification (useful for junk certs / lab targets)",
    )
    p.add_argument("--out", default="results.txt", help="Output file for vulnerable targets")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    console = Console()

    targets = _load_targets(args.list_path)
    if not targets:
        raise SystemExit("No targets found.")

    verify_tls = not args.no_verify_tls

    vulnerable_domains: list[str] = []

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        futures = {
            ex.submit(scan_one, t, args.timeout, verify_tls): t
            for t in targets
        }

        for fut in as_completed(futures):
            res = fut.result()

            if res.error:
                console.print(f"[yellow]ERROR[/yellow] {res.target} ({res.url}) - {res.error}")
                continue

            if res.vulnerable:
                vulnerable_domains.append(_domain_from_target(res.url) or _domain_from_target(res.target))
                console.print(f"[bright_red]VULNERABLE[/bright_red] {res.target} -> {res.url}")
            else:
                console.print(f"[green]SAFE[/green] {res.target} -> {res.url}")

    unique_vuln = _dedupe_preserve_order(vulnerable_domains)
    _write_results(args.out, unique_vuln)

    if unique_vuln:
        console.print(f"\n[bright_red]Saved {len(unique_vuln)} vulnerable targets to {args.out}[/bright_red]")
        return 2

    console.print(f"\n[green]No vulnerable targets found. ({len(targets)} scanned)[/green]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
