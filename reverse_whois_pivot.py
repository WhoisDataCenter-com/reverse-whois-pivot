#!/usr/bin/env python3
"""Pivot from one domain to every domain that shares its registrant email, name, company, phone or name server.

Useful for infrastructure mapping, phishing-campaign clustering and brand-protection investigations.

  export WDC_API_KEY=YOUR_API_KEY
  python3 reverse_whois_pivot.py --domain example.com --out related.csv
"""
import argparse, csv, json, os, sys, urllib.error, urllib.parse, urllib.request

_opener = urllib.request.build_opener()
_opener.addheaders = [("User-Agent", "wdc-reverse-whois-pivot/0.1")]
urllib.request.install_opener(_opener)

BASE = "https://api.whoisdatacenter.com/v4"
PRIVACY = ("redacted", "privacy", "proxy", "whoisguard", "withheld", "not disclosed", "data protected",
           "domains by proxy", "contact privacy", "n/a", "none")

# pivot name -> (v4 endpoint, query parameter, WHOIS record fields that can hold the value)
PIVOTS = {
    "email":      ("email",   "email",   ["registrant_email", "administrative_email", "technical_email"]),
    "name":       ("name",    "name",    ["registrant_name"]),
    "company":    ("company", "company", ["registrant_company"]),
    "phone":      ("phone",   "phone",   ["registrant_phone", "administrative_phone", "technical_phone"]),
    "nameserver": ("nameserver", "nameserver", ["name_server_1", "name_server_2"]),
}


def call(path, api_key, **params):
    params["apiKey"] = api_key
    url = f"{BASE}/{path}?" + urllib.parse.urlencode(params)
    try:
        with urllib.request.urlopen(url, timeout=150) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        print(f"  {path}: HTTP {e.code}", file=sys.stderr)
    except Exception as e:
        print(f"  {path}: {e}", file=sys.stderr)
    return {}


def first_record(resp):
    data = resp.get("data")
    if isinstance(data, list):
        return data[0] if data else {}
    return data if isinstance(data, dict) else {}


def usable(v):
    v = (v or "").strip()
    return bool(v) and not any(p in v.lower() for p in PRIVACY)


def pivot_values(record):
    """Distinct usable (pivot, value) pairs found in one WHOIS record."""
    found = []
    for pivot, (_, _, fields) in PIVOTS.items():
        seen = set()
        for f in fields:
            v = record.get(f)
            if isinstance(v, str) and usable(v) and v.lower() not in seen:
                seen.add(v.lower())
                found.append((pivot, v.strip()))
    return found


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--domain", required=True)
    p.add_argument("--api-key", default=os.environ.get("WDC_API_KEY"))
    p.add_argument("--size", type=int, default=100, help="max domains per pivot (default 100)")
    p.add_argument("--only", help="comma list of pivots: " + ",".join(PIVOTS))
    p.add_argument("--out", help="write results to CSV")
    a = p.parse_args()
    if not a.api_key:
        sys.exit("Set --api-key or WDC_API_KEY")

    record = first_record(call("domain", a.api_key, domain=a.domain))
    if not record:
        sys.exit(f"No WHOIS record found for {a.domain}")
    wanted = set(a.only.split(",")) if a.only else set(PIVOTS)
    pairs = [(k, v) for k, v in pivot_values(record) if k in wanted]
    if not pairs:
        sys.exit("The record has no usable (non-privacy) contact values to pivot on.")

    rows, shared = [], {}
    for pivot, value in pairs:
        endpoint, param, _ = PIVOTS[pivot]
        resp = call(endpoint, a.api_key, size=a.size, **{param: value})
        if not resp:
            print(f"{pivot}: {value!r} -> lookup failed, try again later")
            continue
        items = resp.get("data") or []
        total = resp.get("total_count", len(items))
        print(f"{pivot}: {value!r} -> {total} domains")
        for it in items:
            d = (it.get("domain_name") or "").lower()
            if d and d != a.domain.lower():
                rows.append([pivot, value, d, it.get("create_date", ""), it.get("domain_registrar_name", "")])
                shared.setdefault(d, set()).add(pivot)

    print("\nDomains linked through 2 or more pivots (strongest links):")
    for d, ps in sorted(shared.items(), key=lambda kv: -len(kv[1])):
        if len(ps) >= 2:
            print(f"  {d}: {', '.join(sorted(ps))}")
    print(f"\n{len(shared)} related domains found for {a.domain}")
    if a.out:
        with open(a.out, "w", newline="") as f:
            w = csv.writer(f); w.writerow(["pivot", "value", "domain", "create_date", "registrar"]); w.writerows(rows)


if __name__ == "__main__":
    main()
