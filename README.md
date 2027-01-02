# 陪你睇 / 陪你看 / Side By Side

免費 Android 防騙 app，幫長者免被欺騙。屋企人設定一次，app 自動檢查 SMS、WhatsApp、微信同電郵通知內容，長者乜都唔使做。

Free anti-scam app for elderly users in Hong Kong and Taiwan. Family sets it up once; the app automatically checks SMS, WhatsApp, WeChat and email notifications on-device and warns in large text with voice.

## 功能 Features

- 自動檢查通知內容：SMS / WhatsApp / 微信 WeChat / Gmail / Outlook / QQ Mail
- 三級警示：低風險細橫額（唔使撳任何掣）、中風險彈出卡、高風險全屏警告＋語音＋震動
- 一鍵打俾屋企人／WhatsApp 問屋企人；求助熱線香港 18222、台灣 165
- 家人暗號、白名單、黑名單、自訂規則、30 日警示紀錄
- 警示練習模式，教長者習慣警示畫面
- 語言：繁體中文（香港）、繁體中文（台灣）、English
- 全部喺手機本地分析，訊息內容唔上傳；冇帳戶、冇廣告

## 數據 Data

呢個 repo 係 app 嘅公開數據來源，每日約 11:00 HKT 自動同步：

- `rules/hk_rules.json` — 偵測規則
- `rules/scam_alerts.json` — 騙案卡（金管局 HKMA 警示，繁中香港／台灣／英文）
- `rules/sms_senders.json` — 通訊辦「#」登記發送人（988 個）
- `rules/phishing_hosts.json` — 釣魚／詐騙域名名單（上限 150,000；來源 OpenPhish、Phishing.Database、CERT.pl、Block List Project、ShadowWhisperer）
- `tests/` — 標籤測試集（126 條，含台灣樣本）同回歸測試 runner

App 每日最多檢查一次更新，亦可喺設定頁手動更新；離線用上次下載或內置版本。

## 重要限制 Important limitations

- 只檢查指定 app 嘅通知；WhatsApp／微信必須開啟訊息預覽（顯示內容），否則冇內容可分析
- 唔保證捉晒所有詐騙；低風險只代表暫時未見明顯問題，唔等於安全
- 唔係警方或銀行官方判定；懷疑受騙請打香港 18222／台灣 165 或報警

## 私隱 Privacy

訊息只喺手機本地分析，唔上傳、唔收集個人資料。私隱政策：https://peini-di-privacy.pages.dev/

## 技術 Tech

Kotlin + Jetpack Compose，NotificationListenerService，最低 Android 8.0 (API 26)，target API 36，package `com.peini.di`。

## 聯絡 Contact

support@meowpulse.com
