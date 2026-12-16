# 陪你睇 (Peini Di)

自動檢查 SMS、WhatsApp 同 Gmail 嘅可疑訊息，長輩零操作，屋企人設定一次就全家受惠。

Android 防騙 App MVP — 本地規則優先，支援白名單、自訂規則、WhatsApp/致電問屋企人。

## 功能

- 通知監聽自動檢查（SMS / WhatsApp / Gmail）
- 全屏警告 + 粵語 TTS
- 守護中常駐通知
- WhatsApp / 致電緊急聯絡人
- 白名單（信任聯絡人唔彈警告）
- 自訂本地規則
- 最新騙案警示
- 屋企人設定流程

## 技術梯

- Kotlin + Jetpack Compose
- NotificationListenerService
- DataStore Preferences
- 最低 Android 8.0 (API 26)

## 點樣跑

1. 用 Android Studio 打開本專案
2. 連實體 Android 手機
3. Run
4. 完成屋企人設定，開啟「通知使用權限」
5. 建議關閉電池優化（尤其 OnePlus 等機型）

## 注意

- Google AI Studio / Gemini Developer API 喺香港官方未開放；而家用本地規則。若要雲端 AI 可考慮 Vertex AI。
- 通知監聽係敏感權限，上架 Google Play 需準備私隱政策同用途說明。

## 免責

本 app 提供風險提示，唔係警方或銀行嘅官方判定。懷疑受騙請打防騙易熱線 **18222** 或報警。
