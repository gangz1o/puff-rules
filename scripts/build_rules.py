#!/usr/bin/env python3
"""Daily rule-set collector, normalizer, subdomain pruner, and catalog builder for Puff."""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import ipaddress
import json
import pathlib
import re
import ssl
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES_FILE = ROOT / "sources.json"
PUBLIC_DIR = ROOT / "public"
RULES_DIR = PUBLIC_DIR / "rules"
CATALOG_FILE = PUBLIC_DIR / "catalog.json"

MAX_RULES_PER_SET = 55_000
MAX_FILE_BYTES = 1_800_000
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
KEYWORD_RE = re.compile(r"^[a-z0-9.-]+$")
WILDCARD_RE = re.compile(r"^[a-z0-9.*?_-]+$")

ACTION_TO_ROUTING = {
    "policy": "0",
    "direct": "1",
    "reject": "2",
}


def is_valid_domain(host: str) -> bool:
    if not host or len(host) > 253 or not any(ch.isalpha() for ch in host):
        return False
    return all(bool(DOMAIN_LABEL_RE.match(label)) for label in host.split("."))


def make_ssl_context() -> ssl.SSLContext:
    mac_ca = pathlib.Path("/etc/ssl/cert.pem")
    if mac_ca.exists():
        return ssl.create_default_context(cafile=str(mac_ca))
    return ssl.create_default_context()


SSL_CONTEXT = make_ssl_context()


def fetch_text(url: str) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "PuffRulesBuilder/1.0 (+https://github.com/gangz1o/puff-rules)",
            "Accept": "text/plain, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=30, context=SSL_CONTEXT) as resp:
        return resp.read().decode("utf-8", errors="replace")


def normalize_rule(kind: str, raw_value: str) -> tuple[str, str] | None:
    kind = kind.strip().upper()
    value = raw_value.strip()
    if not value:
        return None
    if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
        host = value.lower().rstrip(".")
        if not is_valid_domain(host):
            return None
        return (kind, host)
    if kind == "DOMAIN-KEYWORD":
        kw = value.lower()
        if not KEYWORD_RE.match(kw):
            return None
        return (kind, kw)
    if kind == "DOMAIN-WILDCARD":
        wc = value.lower()
        if len(wc) > 253 or not WILDCARD_RE.match(wc):
            return None
        return (kind, wc)
    if kind in {"IP-CIDR", "IP-CIDR6"}:
        cidr = value.split(",", 1)[0].strip()
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return None
        return ("IP-CIDR6" if net.version == 6 else "IP-CIDR", str(net))
    if kind == "GEOIP":
        code = value.split(",", 1)[0].strip().upper()
        if code in {"PRIVATE", "LAN"}:
            return ("GEOIP", "PRIVATE")
        if len(code) == 2 and code.isalpha():
            return ("GEOIP", code)
        return None
    if kind in {"SRC-PORT", "DEST-PORT"}:
        if "-" in value:
            a, b = [part.strip() for part in value.split("-", 1)]
            if a.isdigit() and b.isdigit():
                start, end = int(a), int(b)
                if 1 <= start <= end <= 65535:
                    return (kind, f"{start}-{end}")
            return None
        if value.isdigit() and 1 <= int(value) <= 65535:
            return (kind, str(int(value)))
        return None
    if kind == "PROTOCOL":
        proto = value.upper()
        if proto in {"TCP", "UDP"}:
            return (kind, proto)
        return None
    return None


def parse_source(text: str, fmt: str) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
            continue
        if fmt == "domainset":
            if line.startswith("."):
                rule = normalize_rule("DOMAIN-SUFFIX", line[1:])
            else:
                rule = normalize_rule("DOMAIN", line)
            if rule:
                parsed.append(rule)
        elif fmt == "cidrset":
            rule = normalize_rule("IP-CIDR", line)
            if rule:
                parsed.append(rule)
        else:
            if "," not in line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 2:
                continue
            rule = normalize_rule(parts[0], parts[1])
            if rule:
                parsed.append(rule)
    return parsed


def prune_and_dedupe(rules: list[tuple[str, str]]) -> tuple[list[tuple[str, str]], int]:
    """Deduplicate rules and prune redundant subdomains covered by broader DOMAIN-SUFFIX entries."""
    seen: set[tuple[str, str]] = set()
    unique: list[tuple[str, str]] = []
    for item in rules:
        if item not in seen:
            seen.add(item)
            unique.append(item)

    suffix_set = {val for kind, val in unique if kind == "DOMAIN-SUFFIX"}

    def covered_by_parent_suffix(host: str, include_self: bool) -> bool:
        parts = host.split(".")
        start = 0 if include_self else 1
        for i in range(start, len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in suffix_set:
                return True
        return False

    pruned_list: list[tuple[str, str]] = []
    pruned_count = 0
    for kind, val in unique:
        if kind == "DOMAIN" and covered_by_parent_suffix(val, include_self=True):
            pruned_count += 1
            continue
        if kind == "DOMAIN-SUFFIX" and covered_by_parent_suffix(val, include_self=False):
            pruned_count += 1
            continue
        pruned_list.append((kind, val))

    if len(pruned_list) > MAX_RULES_PER_SET:
        pruned_list = pruned_list[:MAX_RULES_PER_SET]

    return pruned_list, pruned_count


def render_arrs(name: str, action: str, rules: list[tuple[str, str]], updated_iso: str) -> str:
    routing_code = ACTION_TO_ROUTING.get(action, "0")
    lines = [
        f"# Puff Curated Rule Set - {name}",
        f"# Updated: {updated_iso}",
        f"# Count: {len(rules)}",
        f"name = {name}",
        f"routing = {routing_code}",
    ]
    for kind, val in rules:
        lines.append(f"{kind},{val}")
    return "\n".join(lines) + "\n"


def render_list(name: str, rules: list[tuple[str, str]], updated_iso: str) -> str:
    lines = [
        f"# {name} ({len(rules)} rules)",
        f"# Updated: {updated_iso}",
    ]
    for kind, val in rules:
        if kind in {"IP-CIDR", "IP-CIDR6", "GEOIP"}:
            lines.append(f"{kind},{val},no-resolve")
        else:
            lines.append(f"{kind},{val}")
    return "\n".join(lines) + "\n"


def render_index_html(catalog: dict) -> str:
    cat_map = {c["id"]: c["name"] for c in catalog["categories"]}
    rows = []
    for item in catalog["rulesets"]:
        badge_bg = {"direct": "#E9FBF0", "reject": "#FEE2E2", "policy": "#EEF2FF"}.get(item["action"], "#F3F4F6")
        badge_fg = {"direct": "#15803D", "reject": "#DC2626", "policy": "#4338CA"}.get(item["action"], "#374151")
        action_label = {"direct": "DIRECT", "reject": "REJECT", "policy": "PROXY"}.get(item["action"], "PROXY")
        rows.append(
            f"""
            <div class="card">
              <div class="top">
                <div>
                  <span class="name">{html.escape(item['name'])}</span>
                  <span class="cat">{html.escape(cat_map.get(item['category'], item['category']))}</span>
                </div>
                <span class="badge" style="background:{badge_bg};color:{badge_fg}">{action_label}</span>
              </div>
              <p class="desc">{html.escape(item['description'])}</p>
              <div class="meta">
                <span>{item['count']:,} 条规则（剪枝 -{item['pruned']:,}）</span>
                <div class="links">
                  <a href="{html.escape(item['url'])}">.arrs</a>
                  <a href="{html.escape(item['listUrl'])}">.list</a>
                </div>
              </div>
            </div>"""
        )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Puff Rules · 每日自动更新规则集</title>
  <style>
    :root {{ color-scheme: light dark; --bg: #f2f2f7; --card: #ffffff; --ink: #111827; --sub: #6b7280; --bd: rgba(15,23,42,.08); --acc: #007aff; }}
    @media (prefers-color-scheme: dark) {{ :root {{ --bg: #000000; --card: #1c1c1e; --ink: #f5f5f7; --sub: #98989f; --bd: rgba(255,255,255,.1); --acc: #0a84ff; }} }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; background: var(--bg); color: var(--ink); }}
    .wrap {{ max-width: 960px; margin: 0 auto; padding: 28px 16px 48px; }}
    header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 20px; }}
    h1 {{ margin: 0; font-size: 24px; letter-spacing: -0.02em; }}
    .sub {{ color: var(--sub); font-size: 13px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px; }}
    .card {{ background: var(--card); border: 0.5px solid var(--bd); border-radius: 18px; padding: 14px 16px; display: flex; flex-direction: column; gap: 8px; }}
    .top {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; }}
    .name {{ font-weight: 600; font-size: 15px; }}
    .cat {{ font-size: 11px; color: var(--sub); margin-left: 6px; }}
    .badge {{ font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 6px; }}
    .desc {{ margin: 0; font-size: 12.5px; color: var(--sub); line-height: 1.45; }}
    .meta {{ display: flex; justify-content: space-between; align-items: center; font-size: 12px; color: var(--sub); margin-top: auto; padding-top: 4px; }}
    .links {{ display: flex; gap: 8px; }}
    a {{ color: var(--acc); text-decoration: none; font-weight: 500; }}
    a:hover {{ text-decoration: underline; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Puff Rules</h1>
        <div class="sub">每日自动采集、去重、剪枝的 Puff 精选分流规则集</div>
      </div>
      <div class="sub">更新于 {html.escape(catalog['updatedAt'])} · <a href="/catalog.json">catalog.json</a></div>
    </header>
    <div class="grid">
      {''.join(rows)}
    </div>
  </div>
</body>
</html>
"""


def main() -> int:
    spec = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))
    base_url = spec["baseUrl"].rstrip("/")
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    RULES_DIR.mkdir(parents=True, exist_ok=True)

    previous_catalog = {}
    if CATALOG_FILE.exists():
        try:
            old = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
            previous_catalog = {item["id"]: item for item in old.get("rulesets", [])}
        except Exception:
            previous_catalog = {}

    now_iso = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    catalog_entries = []
    failures = 0

    for item in spec["rulesets"]:
        rid = item["id"]
        name = item["name"]
        min_rules = int(item.get("minRules", 1))
        collected: list[tuple[str, str]] = []
        fetch_ok = True

        for src in item["sources"]:
            try:
                raw = fetch_text(src["url"])
                collected.extend(parse_source(raw, src["format"]))
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                print(f"[WARN] Failed fetching {rid} from {src['url']}: {exc}", file=sys.stderr)
                fetch_ok = False
                break

        for pair in item.get("extraRules", []):
            if len(pair) == 2:
                normalized = normalize_rule(pair[0], pair[1])
                if normalized:
                    collected.append(normalized)

        rules, pruned = prune_and_dedupe(collected)
        # Keep output safely below Puff SubscriptionClient's 2 MiB download cap.
        while len(rules) > 100 and len(render_arrs(name, item["action"], rules, now_iso).encode("utf-8")) > MAX_FILE_BYTES:
            rules = rules[: int(len(rules) * 0.9)]
        prev = previous_catalog.get(rid)
        arrs_path = RULES_DIR / f"{rid}.arrs"
        list_path = RULES_DIR / f"{rid}.list"

        # Circuit breaker: refuse sudden empty or >50% collapse if we have a previous good snapshot.
        circuit_tripped = (
            not fetch_ok
            or len(rules) < min_rules
            or (prev is not None and prev.get("count", 0) >= 20 and len(rules) < prev["count"] * 0.5)
        )

        if circuit_tripped:
            failures += 1
            if prev and arrs_path.exists():
                print(f"[FALLBACK] Keeping previous snapshot for {rid} (got {len(rules)}, min {min_rules})", file=sys.stderr)
                catalog_entries.append(prev)
                continue
            print(f"[ERROR] No fallback available for {rid} (got {len(rules)})", file=sys.stderr)
            continue

        arrs_body = render_arrs(name, item["action"], rules, now_iso)
        list_body = render_list(name, rules, now_iso)

        # Preserve previous updatedAt if rule content (ignoring timestamp comment) did not change.
        content_hash = hashlib.sha256("\n".join(f"{k},{v}" for k, v in rules).encode("utf-8")).hexdigest()[:16]
        if prev and prev.get("sha256") == content_hash and arrs_path.exists() and list_path.exists():
            entry_updated = prev.get("updatedAt", now_iso)
        else:
            entry_updated = now_iso
            arrs_path.write_text(arrs_body, encoding="utf-8")
            list_path.write_text(list_body, encoding="utf-8")

        catalog_entries.append(
            {
                "id": rid,
                "name": name,
                "category": item["category"],
                "description": item["description"],
                "action": item["action"],
                "count": len(rules),
                "pruned": pruned,
                "sha256": content_hash,
                "updatedAt": entry_updated,
                "url": f"{base_url}/rules/{rid}.arrs",
                "listUrl": f"{base_url}/rules/{rid}.list",
                "sources": sorted({src["repo"] for src in item["sources"]}),
            }
        )
        kb = len(arrs_body.encode("utf-8")) / 1024
        print(f"[OK] {rid:12s} -> {len(rules):6d} rules ({kb:6.1f} KB, pruned {pruned})")

    if not catalog_entries:
        print("[FATAL] Zero rule sets built.", file=sys.stderr)
        return 1

    catalog = {
        "version": 1,
        "updatedAt": now_iso,
        "categories": spec["categories"],
        "rulesets": catalog_entries,
    }
    CATALOG_FILE.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (PUBLIC_DIR / "index.html").write_text(render_index_html(catalog), encoding="utf-8")
    (PUBLIC_DIR / "_headers").write_text(
        "/catalog.json\n"
        "  Cache-Control: public, max-age=600\n"
        "  Access-Control-Allow-Origin: *\n\n"
        "/rules/*\n"
        "  Cache-Control: public, max-age=3600\n"
        "  Content-Type: text/plain; charset=utf-8\n"
        "  Access-Control-Allow-Origin: *\n",
        encoding="utf-8",
    )

    print(f"Done: {len(catalog_entries)} rule sets written ({failures} fallback/failures).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
