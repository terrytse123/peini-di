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
ALERTS_PATH = ROOT / "rules" / "scam_alerts.json"
SENDERS_PATH = ROOT / "rules" / "sms_senders.json"
PHISHING_PATH = ROOT / "rules" / "phishing_hosts.json"
OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHING_DB_URL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
CERT_PL_URL = "https://hole.cert.pl/domains/domains.txt"
BLOCKLIST_SCAM_URL = "https://blocklistproject.github.io/Lists/scam.txt"
BLOCKLIST_PHISHING_URL = "https://blocklistproject.github.io/Lists/phishing.txt"
SHADOWWHISPERER_SCAM_URL = "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/RAW/Scam"
# Shared-platform suffixes: exclude the bare suffix host only (it would
# false-positive everything); specific listed subdomains are kept.
SHARED_PLATFORM_HOSTS = {
    "github.io", "sites.google.com", "blogspot.com", "wordpress.com",
    "r2.dev", "workers.dev", "pages.dev", "netlify.app", "vercel.app",
    "herokuapp.com", "firebaseapp.com", "web.app", "azurewebsites.net",
    "s3.amazonaws.com", "googleusercontent.com",
    # URL shorteners: bare host would flag every shortened link
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
    "shorturl.at", "is.gd", "v.gd", "ow.ly",
}
PHISHING_HOST_CAP = 150_000
# Never list official domains as phishing hosts
OFFICIAL_DOMAINS = [
    "hsbc.com.hk", "hsbc.com", "hangseng.com", "bochk.com", "boc.cn", "sc.com",
    "dbs.com.hk", "dbs.com", "citibank.com.hk", "citi.com", "payme.hsbc.com.hk",
    "octopus.com.hk", "sf-express.com", "hongkongpost.hk", "gov.hk", "hkma.gov.hk",
    "hkicl.com.hk", "fps.hkicl.com.hk", "bea.com.hk", "bankcomm.com.hk", "ccb.com",
    "icbc.com.hk", "ocbc.com.hk", "za.group", "mox.com", "livi.com.hk", "airstarbank.com",
]
OFCA_REGISTRY_URL = "https://www.ofca.gov.hk/filemanager/ofca/en/content_1684/Registry_byID.pdf"
CURATED_SENDERS = ["#ADCC18222", "#PayMe", "#HKPF", "#GovHK", "#18222"]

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


GENERIC_TITLES = {"與銀行有關的騙案通知", "Scam alert related to banks"}

def write_scam_alerts() -> None:
    """Generate rules/scam_alerts.json (home-screen cards) from HKMA."""
    by_lang = {}
    for lang in ("tc", "en"):
        try:
            data = http_get_json(
                f"https://api.hkma.gov.hk/public/scam-alert?lang={lang}&pagesize=50")
            by_lang[lang] = data.get("result", {}).get("records", [])
        except Exception as e:
            print(f"warn: alerts fetch failed {lang}: {e}", file=sys.stderr)
            by_lang[lang] = []
    def norm_date(d):
        d = (d or "").strip()
        if "/" in d:  # en API uses dd/mm/yyyy, tc uses yyyy-mm-dd
            dd, mm, yyyy = d.split("/")
            return f"{yyyy}-{mm}-{dd}"
        return d
    # Preserve existing ja/ko translations (HKMA API has no ja/ko)
    prev_by_id, prev_by_title = {}, {}
    if ALERTS_PATH.exists():
        try:
            for a in json.loads(ALERTS_PATH.read_text(encoding="utf-8")).get("alerts", []):
                prev_by_id[a.get("id")] = a
                prev_by_title[a.get("title_zh")] = a
        except Exception:
            pass
    en_by_date = {}
    for r in by_lang["en"]:
        en_by_date.setdefault(norm_date(r.get("date")), []).append(r)
    alerts, seen_titles = [], set()
    for r in by_lang["tc"]:
        title = (r.get("title") or "").strip()
        if not title or title in GENERIC_TITLES or title in seen_titles:
            continue
        seen_titles.add(title)
        en_title = title
        for cand in en_by_date.get(r.get("date"), []):
            if cand.get("title") and cand["title"] not in GENERIC_TITLES:
                en_title = cand["title"].strip()
                break
        card_id = f"hkma-{r.get('date','')}-{len(alerts)+1}"
        prev = prev_by_id.get(card_id) or prev_by_title.get(title) or {}
        alerts.append({
            "id": card_id,
            "date": (r.get("date") or "")[:7],
            "title_zh": title,
            "title_en": en_title,
            "summary_zh": f"金管局 {r.get('date','')} 發出騙案通知。詳情：{r.get('link','')}",
            "summary_en": f"HKMA scam alert issued {r.get('date','')}. Details: {r.get('link','')}",
            "tips_zh": "唔好撳可疑連結，唔好俾驗證碼。有懷疑打 18222 或問屋企人。",
            "tips_en": "Do not tap suspicious links or share verification codes. Call 18222 or ask family.",
            # ja/ko: preserved translation if same card, else English title
            # fallback + localized template summary/tips
            "title_ja": prev.get("title_ja") or en_title,
            "title_ko": prev.get("title_ko") or en_title,
            "summary_ja": prev.get("summary_ja") or f"香港金融管理局（HKMA）が{r.get('date','')}に詐欺注意情報を発表しました。詳しくは：{r.get('link','')}",
            "summary_ko": prev.get("summary_ko") or f"홍콩금융관리국(HKMA)이 {r.get('date','')}에 사기 경보를 발표했습니다. 자세한 내용: {r.get('link','')}",
            "tips_ja": prev.get("tips_ja") or "怪しいリンクをタップしたり、認証コードを教えたりしないでください。不安なときは18222に電話するか、家族に聞いてください。",
            "tips_ko": prev.get("tips_ko") or "의심스러운 링크를 누르거나 인증 코드를 알려주지 마세요. 의심되면 18222로 전화하거나 가족에게 물어보세요.",
        })
        if len(alerts) >= 5:
            break
    if alerts:
        ALERTS_PATH.write_text(json.dumps(
            {"version": 1, "updated_at": str(date.today()),
             "source": "HKMA scam-alert API", "alerts": alerts},
            ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"scam_alerts.json: {len(alerts)} cards")

def write_sms_senders() -> None:
    """Best-effort: OFCA SMS Sender Registry ('#' sender names).

    Registry_byID.pdf lists registered sender IDs. Parse with pypdf if
    available, else pdftotext. On any failure keep the existing file.
    Never shrink below the existing list (registry PDF may lag).
    """
    try:
        req = urllib.request.Request(OFCA_REGISTRY_URL, headers={"User-Agent": "peini-di-rules-bot"})
        pdf = urllib.request.urlopen(req, timeout=30).read()
        text = ""
        try:
            import io
            from pypdf import PdfReader
            text = "\n".join((pg.extract_text() or "") for pg in PdfReader(io.BytesIO(pdf)).pages)
        except Exception:
            import subprocess, tempfile, os
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
                f.write(pdf); tmp = f.name
            try:
                text = subprocess.run(["pdftotext", "-layout", tmp, "-"],
                                      capture_output=True, text=True, timeout=60).stdout
            finally:
                os.unlink(tmp)
        found = {}
        for line in text.splitlines():
            m = re.match(r"^\s*(#[^\s].*?)\s{2,}\S", line)
            if m:
                v = m.group(1).strip()
                found.setdefault(v.lower(), v)
        if len(found) < 100:
            print(f"sms_senders: only {len(found)} parsed, keeping existing")
            return
        # merge with existing + curated so list never shrinks
        if SENDERS_PATH.exists():
            try:
                for v in json.loads(SENDERS_PATH.read_text(encoding="utf-8")).get("senders", []):
                    found.setdefault(v.lower(), v)
            except Exception:
                pass
        for v in CURATED_SENDERS:
            found.setdefault(v.lower(), v)
        senders = sorted(found.values(), key=str.lower)
        SENDERS_PATH.write_text(json.dumps(
            {"updated_at": str(date.today()),
             "source": "OFCA SMS Sender Registry (Registry_byID.pdf) + curated additions",
             "senders": senders}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"sms_senders.json: {len(senders)} registered senders")
    except Exception as e:
        print(f"sms_senders update skipped: {e}")


def _fetch_hosts(url: str, is_url_list: bool) -> set:
    from urllib.parse import urlparse
    req = urllib.request.Request(url, headers={"User-Agent": "peini-di-rules-bot"})
    text = urllib.request.urlopen(req, timeout=120).read().decode("utf-8", "ignore")
    hosts = set()
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        if not is_url_list:
            # hosts format "0.0.0.0 domain" -> take last token
            parts = line.split()
            line = parts[-1] if parts else ""
        host = (urlparse(line).hostname or "") if is_url_list else line.split("/")[0].split(":")[0]
        host = host.strip(".")
        if not host or "." not in host or " " in host:
            continue
        if host in SHARED_PLATFORM_HOSTS:
            continue
        if any(host == d or host.endswith("." + d) for d in OFFICIAL_DOMAINS):
            continue
        hosts.add(host)
    return hosts


def write_phishing_hosts() -> None:
    """Best-effort merge of free phishing/scam host feeds.

    OpenPhish (URLs), CERT Polska warning list, Block List Project
    scam + phishing (hosts format), ShadowWhisperer scam list and
    Phishing.Database ACTIVE domains. Each source is fetched
    independently; one failing keeps the others. Merged list is
    capped: scam-focused sources (OpenPhish, Block List Project
    scam, ShadowWhisperer) and CERT.pl first, then Block List
    Project phishing + Phishing.Database hosts most relevant to
    HK users, so the app download stays small. The app matches
    hosts offline; no message URLs are ever uploaded. On total
    failure / too few hosts, keep old file.
    """
    import hashlib
    per_source = {}
    for name, url, is_url in [
        ("OpenPhish", OPENPHISH_URL, True),
        ("CERT Polska", CERT_PL_URL, False),
        ("BlockListProject scam", BLOCKLIST_SCAM_URL, False),
        ("BlockListProject phishing", BLOCKLIST_PHISHING_URL, False),
        ("ShadowWhisperer scam", SHADOWWHISPERER_SCAM_URL, False),
        ("Phishing.Database", PHISHING_DB_URL, False),
    ]:
        try:
            per_source[name] = _fetch_hosts(url, is_url)
            print(f"phishing_hosts: {name} {len(per_source[name])} hosts")
        except Exception as e:
            per_source[name] = set()
            print(f"phishing_hosts: {name} fetch failed: {e}")
    priority = (per_source["OpenPhish"] | per_source["CERT Polska"]
                | per_source["BlockListProject scam"]
                | per_source["ShadowWhisperer scam"])
    rest = (per_source["BlockListProject phishing"]
            | per_source["Phishing.Database"]) - priority
    if len(priority) + len(rest) < 50:
        print("phishing_hosts: too few hosts total, keeping existing")
        return
    if len(priority) > PHISHING_HOST_CAP:
        # Deterministic broad sample if priority sources alone overflow
        priority = set(sorted(priority, key=lambda h: hashlib.sha256(h.encode()).hexdigest())[:PHISHING_HOST_CAP])
        rest = set()
    room = PHISHING_HOST_CAP - len(priority)
    if len(rest) > room:
        relevant_re = re.compile(
            r"(hk|hongkong|hsbc|hangseng|hase|bochk|payme|octopus|sf-express|"
            r"hkpost|bank|login|secure|verify|account|wallet|binance|paypal|"
            r"apple|microsoft|google|amazon|netflix|facebook|instagram|"
            r"whatsapp|telegram)")
        relevant = sorted((h for h in rest if relevant_re.search(h)),
                          key=lambda h: hashlib.sha256(h.encode()).hexdigest())
        others = sorted((h for h in rest if not relevant_re.search(h)),
                        key=lambda h: hashlib.sha256(h.encode()).hexdigest())
        rest = set((relevant + others)[:room])
        print(f"phishing_hosts: capped fill to {len(rest)}")
    hosts = priority | rest
    PHISHING_PATH.write_text(json.dumps(
        {"updated_at": str(date.today()),
         "source": "OpenPhish + CERT Polska + Block List Project (scam/phishing) + ShadowWhisperer scam + Phishing.Database (ACTIVE)",
         "hosts": sorted(hosts)}, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8")
    print(f"phishing_hosts.json: {len(hosts)} phishing hosts")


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

    write_scam_alerts()
    write_sms_senders()
    write_phishing_hosts()
    RULES_PATH.write_text(
        json.dumps(rules, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
