#!/usr/bin/env python3
"""
Update rules/hk_rules.json from Hong Kong public sources.

Primary source (official open API):
  HKMA scam-alert  https://api.hkma.gov.hk/public/scam-alert?lang=tc

Also merges a curated HK seed keyword list so the pack never shrinks
when the API only returns generic titles.

Safe design:
  - Only ADDS keywords / never deletes curated ones
  - Bumps version only when keywords actually change
  - Writes a small snapshot of latest HKMA titles for audit
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES_PATH = ROOT / "rules" / "hk_rules.json"
SNAPSHOT_PATH = ROOT / "rules" / "hkma_alerts_snapshot.json"

HKMA_URLS = [
    "https://api.hkma.gov.hk/public/scam-alert?lang=tc&pagesize=50",
    "https://api.hkma.gov.hk/public/scam-alert?lang=en&pagesize=50",
]

# Always keep these Hong Kong terms in the bank/FPS category
SEED_BANK = [
    "滙豐", "恒生", "中銀", "渣打", "星展", "花旗", "東亞", "工銀", "建行",
    "銀行", "戶口", "凍結", "驗證", "轉數快", "fps", "異常登入", "安全驗證",
    "帳戶出現異常", "香港銀行同業結算", "hkicl", "結算",
]

SEED_COURIER = [
    "順豐", "sf express", "香港郵政", "包裹", "清關", "關稅", "派送失敗",
    "領取", "無法派送", "地址錯誤", "補交",
]

SEED_GOV = [
    "入境處", "警務處", "海關", "稅務", "庫務署", "金管局", "反詐騙",
    "政府", "csl", "3香港", "數碼通", "中國移動", "pccw", "網上行",
    "adcc", "18222", "守網者",
]

# Brand-like tokens often appear in HKMA / ADCC style titles
BRAND_HINTS = [
    "滙豐", "恒生", "中銀", "渣打", "星展", "花旗", "東亞",
    "淘寶", "拼多多", "順豐", "香港航空", "yoho", "paypal",
    "google", "whatsapp", "wechat", "binance", "富途", "盈透",
]


def http_get_json(url: str) -> dict:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "peini-di-rules-bot/1.0 (+https://github.com/terrytse123/peini-di)"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_hkma_records() -> list[dict]:
    seen = set()
    records = []
    for url in HKMA_URLS:
        try:
            data = http_get_json(url)
        except Exception as e:
            print(f"warn: fetch failed {url}: {e}", file=sys.stderr)
            continue
        for row in data.get("result", {}).get("records", []):
            key = (row.get("date"), row.get("title"), row.get("link"))
            if key in seen:
                continue
            seen.add(key)
            records.append(row)
    return records


def extract_keywords_from_titles(records: list[dict]) -> list[str]:
    found = []
    for r in records:
        title = (r.get("title") or "").lower()
        for hint in BRAND_HINTS:
            if hint.lower() in title:
                found.append(hint)
        # Capture 偽冒 / 假冒 collocates lightly via known Chinese bank words already in seed
        if "偽冒" in title or "假冒" in title or "騙" in title:
            if "網站" in title:
                found.append("偽冒網站")
            if "銀行" in title:
                found.append("銀行")
    # de-dupe preserve order
    out = []
    for x in found:
        if x not in out:
            out.append(x)
    return out


def merge_keywords(existing: list[str], extra: list[str]) -> list[str]:
    out = list(existing)
    lower = {x.lower() for x in out}
    for x in extra:
        if x.lower() not in lower:
            out.append(x)
            lower.add(x.lower())
    return out


def find_category(rules: dict, cat_id: str) -> dict | None:
    for c in rules.get("categories", []):
        if c.get("id") == cat_id:
            return c
    return None


def main() -> int:
    if not RULES_PATH.exists():
        print(f"missing {RULES_PATH}", file=sys.stderr)
        return 1

    rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    before = json.dumps(rules, ensure_ascii=False, sort_keys=True)

    records = fetch_hkma_records()
    extracted = extract_keywords_from_titles(records)
    print(f"HKMA records: {len(records)}, extracted hints: {extracted}")

    bank = find_category(rules, "bank_fps")
    courier = find_category(rules, "courier")
    gov = find_category(rules, "gov_telco")

    if bank:
        bank["keywords"] = merge_keywords(bank.get("keywords", []), SEED_BANK + extracted)
    if courier:
        courier["keywords"] = merge_keywords(courier.get("keywords", []), SEED_COURIER)
    if gov:
        gov["keywords"] = merge_keywords(gov.get("keywords", []), SEED_GOV)

    rules["source_note"] = (
        "Hong Kong focused. Auto-merged from HKMA public scam-alert API "
        "+ curated seed keywords. Review ADCC alerts manually for new scripts."
    )

    # snapshot for humans
    SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT_PATH.write_text(
        json.dumps(
            {
                "fetched_at": str(date.today()),
                "count": len(records),
                "records": records[:30],
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    after = json.dumps(rules, ensure_ascii=False, sort_keys=True)
    changed = before != after
    if changed:
        rules["version"] = int(rules.get("version", 1)) + 1
        rules["updated_at"] = str(date.today())
        print(f"rules changed -> version {rules['version']}")
    else:
        print("no keyword changes")

    RULES_PATH.write_text(
        json.dumps(rules, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
