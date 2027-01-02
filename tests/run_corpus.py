#!/usr/bin/env python3
"""陪你睇 detection corpus runner.

Mirrors ScamAnalyzer.kt scoring in Python:
  --mode baseline : v0.3.8 logic (faithful mirror, for before/after)
  --mode new      : v0.3.9 combo-group scoring + sender memory
Loads hk_rules.json / sms_senders.json / phishing_hosts.json from the
app assets (or repo rules/ when run inside the repo clone).
"""
import argparse, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CANDIDATES = [
    os.path.join(HERE, "..", "source-fix", "peini_di_mvp", "app", "src", "main", "assets"),
    os.path.join(HERE, "..", "rules"),
    os.path.join(HERE, "rules"),
]
ASSETS = next((c for c in CANDIDATES if os.path.exists(os.path.join(c, "hk_rules.json"))), CANDIDATES[0])
RULES = json.load(open(os.path.join(ASSETS, "hk_rules.json")))
REGISTERED = {s.lower() for s in json.load(open(os.path.join(ASSETS, "sms_senders.json")))["senders"]}
PHISHING = set(json.load(open(os.path.join(ASSETS, "phishing_hosts.json")))["hosts"])

INSTITUTION = ["滙豐","恒生","中銀","渣打","星展","花旗","東亞","銀行","轉數快","順豐","香港郵政",
    "金管局","警務處","入境處","海關","稅務","政府","數碼通","中國移動","八達通","hsbc",
    "hang seng","bank","sf express","hkpost","octopus","payme","csl","pccw","gov","健保署","國稅局","中華郵政","黑貓宅急便","蝦皮","165"]
OFFICIAL = ["hsbc.com.hk","hsbc.com","hangseng.com","bochk.com","boc.cn","sc.com","dbs.com.hk",
    "dbs.com","citibank.com.hk","citi.com","payme.hsbc.com.hk","octopus.com.hk","sf-express.com",
    "hongkongpost.hk","gov.hk","hkma.gov.hk","hkicl.com.hk","fps.hkicl.com.hk","bea.com.hk",
    "bankcomm.com.hk","ccb.com","icbc.com.hk","ocbc.com.hk","za.group","mox.com","livi.com.hk",
    "airstarbank.com","hkcsl.com","gov.tw","post.gov.tw","nhi.gov.tw","165.npa.gov.tw","shopee.tw","t-cat.com.tw","line.me"]
BRAND = ["hsbc","hangseng","hase","bochk","scbhk","dbs","citi","payme","octopus","sfexpress",
    "hkpost","hkma","govhk","fpshk","hkicl"]
SHORTENERS = ["bit.ly","tinyurl.com","t.co","rebrand.ly","cutt.ly","is.gd","rb.gy","t.ly",
    "goo.gl","shorturl.at","ow.ly","buff.ly"]
BAD_TLDS = [".top",".xyz",".click",".live",".online",".site",".icu",".buzz",".vip",".cc",
    ".tk",".gq",".club"]
URL_RE = re.compile(r"(?i)(?:https?://|www\.)[^\s<>\"']+")

def check_links(content):
    lookalike = suspicious = official = known = False
    has_link = False
    for raw in URL_RE.findall(content or ""):
        has_link = True
        url = raw.rstrip(".,)]。，")
        after = url.split("://", 1)[-1]
        authority = re.split(r"[/?#]", after)[0]
        if "@" in authority: suspicious = True
        host = authority.rsplit("@", 1)[-1].split(":")[0].lower().strip(".")
        if not host: continue
        is_official = any(host == d or host.endswith("." + d) for d in OFFICIAL)
        if is_official: official = True
        labels = host.split(".")
        if len(labels) == 4 and all(x.isdigit() and 0 <= int(x) <= 255 for x in labels): suspicious = True
        if "xn--" in host: suspicious = True
        if len(labels) >= 5: suspicious = True
        if any(host.endswith(t) for t in BAD_TLDS): suspicious = True
        if any(host == s or host.endswith("." + s) for s in SHORTENERS): suspicious = True
        if not is_official:
            squashed = host.replace("-", "").replace(".", "")
            if any(b in squashed for b in BRAND): lookalike = True
        h = host
        while "." in h:
            if h in PHISHING: known = True; break
            h = h.split(".", 1)[1]
    return dict(lookalike=lookalike, suspicious=suspicious, official=official,
                known=known, has_link=has_link)

def category_hits(sender, content):
    text = (content or "").lower(); sender_l = (sender or "").lower()
    has_urgent = any(k.lower() in text for k in RULES["urgent_keywords"])
    has_link = any(x in text for x in ("http", "www", "連結", "链接"))
    out = []
    for cat in RULES["categories"]:
        hits = sum(1 for kw in cat["keywords"]
                   if kw.lower() in text or kw.lower() in sender_l)
        if hits < cat.get("min_keyword_hits", 1): continue
        if cat.get("require_any_urgent") and not has_urgent: continue
        if cat.get("require_link") and not has_link: continue
        if cat.get("max_content_length") and len(content or "") > cat["max_content_length"]: continue
        out.append((cat, hits))
    return out, has_urgent, has_link

# ---------------- baseline v0.3.8 ----------------
def analyze_baseline(s):
    sender, content = s.get("sender"), s.get("content")
    is_sms = s.get("channel") == "sms"
    text = (content or "").lower(); sender_l = (sender or "").lower()
    matched, score = [], 0
    cats, _, _ = category_hits(sender, content)
    for cat, _ in cats:
        matched.append(cat["label_zh"]); score += cat["score"]
    if any(p.lower() in text for p in RULES["suspicious_link_patterns"]):
        matched.append("可疑短網址"); score += 1
    if is_sms and REGISTERED:
        st = (sender or "").strip()
        claims = any(k in text or k in sender_l for k in INSTITUTION)
        if st.startswith("#") and st.lower() in REGISTERED: score -= 2
        elif st.startswith("#"): matched.append("假#"); score += 2
        elif claims and st: matched.append("機構普通號碼"); score += 2
    lc = check_links(content)
    if lc["known"]: matched.append("釣魚名單"); score += 4
    if lc["lookalike"]: matched.append("仿冒連結"); score += 3
    if lc["suspicious"]: matched.append("可疑連結特徵"); score += 2
    if lc["official"] and not lc["lookalike"] and not lc["known"]: score -= 2
    if score >= RULES["high_score_threshold"] or (score >= 1 and any(
            "銀行" in m or "速遞" in m for m in matched)):
        return "HIGH", score, matched
    if score >= RULES["medium_score_threshold"]:
        return "MEDIUM", score, matched
    return "LOW", score, matched

# ---------------- new v0.3.9 combo scoring ----------------
# Keep in sync with ScamAnalyzer.kt companion lists.
MONEY_PHRASES = ["轉帳","過數","入錢","借錢","繳費","補交","保證金","入金","贖我",
    "提供驗證碼","提供密碼","回覆驗證碼","輸入密碼","支付密碼","信用卡資料",
    "银行卡密码","验证码和密码","輸入銀行戶口","提供银行卡","付款連結","更新付款","支付密码","输入密码","提供验证码",
    "转账","汇款","保证金","guaranteed return","investment opportunity","匯款","解除分期","操作atm","atm操作","到atm","購買點數","遊戲點數","繳納保證金","轉入安全帳戶","安全帳戶"]
CREDENTIAL_PHRASES = ["提供驗證碼","提供密碼","回覆驗證碼","輸入密碼","支付密碼",
    "信用卡資料","银行卡密码","验证码和密码","提供银行卡","支付密码","输入密码","提供验证码"]
URGENCY_EXTRA = ["急用","即刻","馬上","立刻","唔好打俾","不要告诉","唔好同人講","不要告訴","不要掛斷","保持通話","立即處理","逾期將"]
NEW_NUMBER = ["換咗新號碼","換了新號碼","換咗新微信","換了新微信","新號碼","新号码",
    "用呢個號碼","用这个号码","手機壞咗","手机坏了","舊嗰個唔用","旧的那个不用"]
IMPERSONATION_EXTRA = ["銀行職員","银行客服","銀行客服","海關職員","政府工作人员","公安人員",
    "穩賺","保證賺","保证赚","稳赚","保證回報","保证回報","日賺","稳赚不赔","穩賺不賠"]
TW_SCAM_KEYWORDS = ["健保署","健保卡","國稅局","退稅","中華郵政","黑貓宅急便","宅急便",
    "蝦皮","line投資","line 投資","投資群組","165專員","165客服","解除分期付款","解除分期",
    "分期付款設定錯誤","重複扣款","包裹無法配送","包裹異常","海關包裹","監管帳戶","偵查不公開"]
NEGATIONS = ["切勿","唔好","不要","不會","絕不","勿","never","do not","don't","won't"]
CAT_GROUP = {"bank_fps": ("impersonation", 2), "courier": ("impersonation", 2),
             "gov_telco": ("impersonation", 2), "subscription_scam": ("impersonation", 2),
             "family_scam": ("money", 2), "investment": ("money", 2)}

def phrase_hit(text, phrases):
    """Phrase present, ignoring occurrences preceded by a negation
    (e.g. 切勿向任何人提供驗證碼 is a warning, not a request)."""
    for p in phrases:
        start = 0
        while True:
            i = text.find(p, start)
            if i < 0: break
            window = text[max(0, i - 12):i]
            if not any(n in window for n in NEGATIONS):
                return True
            start = i + len(p)
    return False

def analyze_new(s):
    sender, content = s.get("sender") or "", s.get("content") or ""
    is_sms = s.get("channel") == "sms"
    hist = s.get("history") or {}
    text = content.lower(); sender_l = sender.lower()
    groups, reasons = {}, []
    def add(group, points, reason):
        if points > groups.get(group, 0):
            groups[group] = points
        if reason not in reasons: reasons.append(reason)
    hard = False
    lc = check_links(content)
    if lc["known"]:
        hard = True; add("link", 4, "釣魚名單命中")
    cats, has_urgent, _ = category_hits(sender, content)
    for cat, hits in cats:
        content_hits = sum(1 for kw in cat["keywords"] if kw.lower() in text)
        if content_hits == 0:
            continue  # keyword only in sender name (e.g. 銀行推廣) is not impersonation
        if cat["id"] == "family_scam" and hits < 2:
            continue  # single weak family keyword (我係/出事) is normal chat
        g, pts = CAT_GROUP.get(cat["id"], ("impersonation", 2))
        add(g, pts, cat["label_zh"])
    if any(k in text for k in IMPERSONATION_EXTRA):
        add("impersonation", 2, "聲稱職員/客服")
    if any(k in text for k in NEW_NUMBER):
        add("impersonation", 2, "聲稱換新號碼")
    if has_urgent or any(k in text for k in URGENCY_EXTRA):
        add("urgency", 1, "迫切語氣")
    money = phrase_hit(text, MONEY_PHRASES)
    if any(k in text for k in TW_SCAM_KEYWORDS) and (money or (lc["has_link"] and not lc["official"]) or has_urgent or any(k in text for k in URGENCY_EXTRA)):
        add("impersonation", 2, "台灣常見詐騙話術")
    credential = phrase_hit(text, CREDENTIAL_PHRASES)
    if money:
        add("money", 2, "要求轉帳/付款/提供資料")
    if lc["lookalike"]:
        add("link", 3, "仿冒連結")
    elif lc["suspicious"]:
        add("link", 2, "可疑連結特徵")
    elif lc["has_link"] and not lc["official"]:
        add("link", 1, "不明連結")
    # sender signals
    st = sender.strip()
    registered = is_sms and st.startswith("#") and st.lower() in REGISTERED
    if is_sms and st.startswith("#") and not registered:
        hard = True; add("sender", 2, "假「#」發送人")
    elif is_sms and not registered and st:
        if re.fullmatch(r"\+?\d[\d\s-]{6,}\d", st) and any(k in text or k in sender_l for k in INSTITUTION):
            add("sender", 2, "聲稱機構但普通號碼")
    numeric = bool(re.fullmatch(r"\+?\d[\d\s-]{6,}\d", st))
    if numeric and hist.get("seen", 0) == 0 and ("money" in groups or "link" in groups):
        add("sender", 1, "陌生號碼首次出現")
    score = sum(groups.values())
    if registered: score -= 2
    if lc["official"] and not lc["lookalike"] and not lc["known"]: score -= 2
    known_sender = hist.get("low", 0) >= 3
    if known_sender and not hard: score -= 2
    # genuine-pattern dampener: registered # sender, no credential
    # request, and no link or only an official link -> LOW
    if registered and not hard and not credential and (not lc["has_link"] or lc["official"]):
        return "LOW", score, reasons + ["登記「#」發送人"]
    present = [g for g in groups if groups[g] > 0]
    if hard or (score >= 4 and len(present) >= 2):
        return "HIGH", score, reasons
    if score >= 2 or ("money" in groups and "urgency" in groups):
        return "MEDIUM", score, reasons
    return "LOW", score, reasons

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["baseline", "new"], default="new")
    ap.add_argument("--corpus", default=os.path.join(HERE, "corpus.json"))
    args = ap.parse_args()
    samples = json.load(open(args.corpus))["samples"]
    fn = analyze_baseline if args.mode == "baseline" else analyze_new
    correct = fp = fn_ = 0
    misses = []
    for s in samples:
        level, score, reasons = fn(s)
        if level == s["expected"]:
            correct += 1
        else:
            misses.append((s, level, score, reasons))
            if s["expected"] == "LOW" and level in ("MEDIUM", "HIGH"): fp += 1
            if s["expected"] in ("MEDIUM", "HIGH") and level == "LOW": fn_ += 1
    print(f"mode={args.mode} n={len(samples)} exact={correct}/{len(samples)} "
          f"({correct/len(samples)*100:.1f}%) FP(genuine->alert)={fp} FN(scam->LOW)={fn_}")
    for s, level, score, reasons in misses:
        print(f"  MISS {s['id']}: expected {s['expected']} got {level} "
              f"score={score} [{', '.join(reasons)}] {s['sender']}: {s['content'][:60]}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
