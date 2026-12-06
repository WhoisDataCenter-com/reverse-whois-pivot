# Reverse WHOIS Pivot

Start from one domain and find every other domain tied to it by the same **registrant email, name, company, phone or name server**. Domains linked through two or more of these are the strongest leads.

## Requirements
Python 3.8+ (standard library only) and an API key: https://app.whoisdatacenter.com/sign-up

## Run
```bash
export WDC_API_KEY=YOUR_API_KEY
python3 reverse_whois_pivot.py --domain example.com --out related.csv
python3 reverse_whois_pivot.py --domain example.com --only email,company --size 50
```

## How it works
1. `GET /v4/domain?domain=example.com` — reads the WHOIS record.
2. For each usable contact value it calls the reverse lookup: `/v4/email`, `/v4/name`, `/v4/company`, `/v4/phone`, `/v4/nameserver`.
3. Values hidden by privacy services (redacted, proxy, WhoisGuard …) are skipped, since they match thousands of unrelated domains.
4. Prints related domains and the ones that share 2+ pivots.

Every call uses API credits; `--size` limits how many domains come back per pivot.

## Notes
- A shared contact is a lead, not proof that the same person runs both domains.
- Docs: https://whoisdatacenter.com/api-documentation/
