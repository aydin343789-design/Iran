# ماژول بومی اندروید پیام‌رسان ایران (`ir.iran.mesh`)

این پوشه پیاده‌سازی بومی **Kotlin + Capacitor** برای شبکهٔ مش آفلاین چندمسیره (BLE GATT + Wi-Fi Direct)، صف ماندگار SQLite نسخهٔ ۳ (WAL)، مسیریابی چندمرحله‌ای با رسید تحویل (ACK)، و اعلان‌های دوربرد را در اختیار می‌گذارد.

## اجزای اصلی
- `IranMeshCapacitorPlugin.kt`: پل واقعی Capacitor (`@CapacitorPlugin(name = "IranMesh")`) متصل به `src/core/native.ts`.
- `MainActivity.kt`: ثبت افزونه پیش از بارگذاری WebView.
- `IranMeshRouter.kt`: سربرگ ۱۶ بایتی دقیقاً هم‌قالب با `src/core/meshRouter.ts`، شناسهٔ یکتای ۸ کاراکتری SHA-256 از کلید عمومی Ed25519، کاهش `hopLimit` و ارسال رسید تحویل (ACK).
- `MeshDatabase.kt`: پایگاه داده SQLite نسخهٔ ۳ با حالت WAL شامل `dtn_bundles`، `outbox_queue` با backoff نمایی، `delivery_receipts`، `transfer_checkpoints`، `seen_packets` و `missed_alerts`.
- `MeshForegroundService.kt`: سرویس پس‌زمینه هماهنگ‌کنندهٔ BLE GATT و Wi-Fi Direct، دریافت/ارسال ACK و تخلیهٔ صف Store-and-Forward.
- `BleMeshEngine.kt` / `WifiDirectMeshEngine.kt` / `KeystoreCryptoVault.kt` / `IranAlertNotifier.kt`: موتورهای سخت‌افزاری، مخزن کلید سخت‌افزاری و اعلان بومی.

## ساخت APK روی سیستم دارای Android SDK / Gradle
> توجه: محیط ابری وب فاقد `Android SDK` و `Gradle` است؛ کامپایل نهایی APK باید روی رایانهٔ محلی یا CI دارای Android Studio انجام شود:

```bash
npm run build
npm install @capacitor/core @capacitor/cli @capacitor/android
npx cap add android
# کپی android-native/src/main/java/ir/iran/mesh/* به android/app/src/main/java/ir/iran/mesh/
# ادغام مجوزهای android-native/AndroidManifest.xml در android/app/src/main/AndroidManifest.xml
npx cap sync android
cd android && ./gradlew assembleDebug
```

## پروتکل آزمایش میدانی ۳ گوشی واقعی در حالت هواپیما
1. روی ۳ گوشی اندرویدی (الف، ب، ج) APK را نصب کنید و **حالت هواپیما (Airplane Mode)** را روشن کنید.
2. فقط **Bluetooth** و **Wi-Fi** (بدون اتصال به هیچ مودم/اینترنت) را فعال کنید و مجوزهای «دستگاه‌های نزدیک» و «اعلان» را بدهید.
3. گوشی‌های **الف** و **ج** را خارج از برد مستقیم بلوتوث یکدیگر بگذارید و گوشی **ب** را بین آن دو قرار دهید.
4. از گوشی **الف** یک پیام رمزنگاری‌شده برای **ج** بفرستید؛ گوشی **ب** آن را در `outbox_queue` ذخیره و بدون دسترسی به متن، به **ج** منتقل می‌کند.
5. پس از دریافت در **ج**، رسید تحویل امضاشده (`ACK`) از مسیر **ج → ب → الف** برمی‌گردد و ردیف مربوطه در صف `outbox_queue` به وضعیت `delivered` تغییر می‌کند.
6. برای آزمایش نرم‌افزاری همان چرخه بدون سخت‌افزار اجرا کنید:
```bash
npx tsx scripts/test-three-phone-mesh.ts
```
