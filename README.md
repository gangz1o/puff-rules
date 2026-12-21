# Puff Rules

Daily curated, deduplicated, and subdomain-pruned routing rule sets for **Puff** (iOS / macOS), distributed globally via Cloudflare Pages at `https://rules.oiilink.com`.

## How It Works
- **Daily Schedule**: GitHub Actions runs [`scripts/build_rules.py`](scripts/build_rules.py) every day at `04:00 UTC+8` (`20:00 UTC`).
- **Optimization**: Deduplicates entries, prunes redundant subdomains already covered by parent `DOMAIN-SUFFIX` rules, and filters to Puff's supported rule types to minimize iOS `NetworkExtension` memory usage.
- **Circuit Breaker**: Rejects empty or collapsed upstream fetches (>50% drop) and preserves the last known good snapshot.
- **Index**: [`https://rules.oiilink.com/catalog.json`](https://rules.oiilink.com/catalog.json)

## Upstream Credits
- [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)
- [Loyalsoldier/surge-rules](https://github.com/Loyalsoldier/surge-rules)
