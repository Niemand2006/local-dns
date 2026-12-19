# LocalDNS Android-App (Kotlin + Jetpack Compose)

Native Android-Begleit-App für **LocalDNS** (Android 8.0+ / API 26–35).

## Funktionen
- **Dashboard & 1-Klick-Pause:** Live-KPIs (Gesamtanfragen, Blockiert & Quote, DNS-Cache, Lokale Antworten) + 5/15/30 Min. Pause.
- **Android Quick-Settings-Tile:** Statusleiste herunterziehen → 1-Tap schaltet den Blocker 5 Min. auf Pause oder sofort wieder aktiv.
- **Homescreen-Widget:** Zeigt Anfragen, Blockrate & Status direkt auf dem Startbildschirm inkl. 1-Tap-Pause & Refresh.
- **Live Query-Log:** Suche, Filter (Alle / Blockiert / Erlaubt) und 1-Tap Freigeben/Sperren.
- **Geräte & 15-Min.-Freigabe:** Alle registrierten & erkannten Geräte (numerisch nach IP sortiert) inkl. Hersteller, DNS-Hinweis & 1-Tap „⏱ 15m freigeben“.
- **Optionaler DoH-Tunnel (Port 443):** Lokaler DNS-only `VpnService`, der DNS-Anfragen per HTTPS (`POST /dns-query/<token>`) schickt — ideal in WLANs, die Port 853 (DoT) sperren.
- **Sichere Speicherung:** Zugangsdaten werden über `EncryptedSharedPreferences` im Android Keystore gespeichert.

## APK bauen

### Weg 1: Automatisch über GitHub Actions (ohne lokales Android SDK)
1. Repository auf GitHub pushen (enthält bereits `.github/workflows/android-apk.yml`).
2. Auf GitHub unter **Actions → Build LocalDNS Android APK → Run workflow** klicken.
3. Nach ca. 2 Minuten das fertige Artefakt **`LocalDNS-Android-APK`** (`app-debug.apk`) herunterladen und aufs Handy übertragen.

### Weg 2: Lokal mit Android Studio
1. Ordner `android-app/` in **Android Studio** öffnen.
2. Gradle-Sync abwarten → **Build → Build Bundle(s) / APK(s) → Build APK(s)**.
3. Die fertige APK liegt unter `android-app/app/build/outputs/apk/debug/app-debug.apk`.
