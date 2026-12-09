# نظام جمعيتي (سيرفر + قاعدة بيانات + حسابات مستخدمين)

هذا المشروع يحتوي على السيرفر والواجهة الأمامية وقاعدة البيانات بحيث يسجّل كل مستخدم حسابه الخاص ويدير جمعياته بشكل مستقل وآمن.

## المتطلبات
- Node.js (الإصدار 18 أو أحدث)

## خطوات التشغيل على جهازك أو السيرفر
1. افتح الترمينال داخل المجلد ونفّذ:
   ```bash
   npm install
   ```
2. شغّل السيرفر:
   ```bash
   npm start
   ```
3. افتح المتصفح على:
   `http://localhost:3000`

## ملاحظات الأمان والنشر
- غيّر متغير البيئة `JWT_SECRET` عند الرفع على سيرفر حقيقي (مثل Render أو Railway أو VPS).
- يتم حفظ كل البيانات تلقائياً في ملف قاعدة البيانات `gam3eya.db` (SQLite) داخل نفس المجلد.

## الدفع الجزئي والمتأخرات (ديسمبر 2026)
- كل شهر لكل عضو متسجل بمبلغ `{ paid, amount, method, date }` مش علامة ✓. الشكل القديم `true/false` لسه مقروء: `true` = القسط كامل.
- المتأخرات = الباقي من الشهور اللي قبل الشهر الحالي، وبتظهر في صف العضو وفي كارت الشهر وفي شريط الشهر.
- الترحيل بيشتغل لوحده أول ما السيرفر يقوم (`migrateCirclesToAmounts` في `server.js`)، وبياخد نسخة من كل صف في جدول `circles_backup_v2` **قبل** ما يعدله، في نفس الـ transaction. لو الترحيل فشل السيرفر بيكمل عادي بالشكل القديم.
- **الرجوع لو حصلت مشكلة** (اختار واحدة):
  1. `UPDATE circles SET data_json = b.data_json FROM circles_backup_v2 b WHERE circles.id = b.id;` (PostgreSQL) أو
     `UPDATE circles SET data_json = (SELECT data_json FROM circles_backup_v2 b WHERE b.id = circles.id) WHERE id IN (SELECT id FROM circles_backup_v2);` (SQLite)
  2. أو رجّع الكوميت اللي قبل التغيير (`git revert`) وانشر تاني: الكود القديم بيقرا `paid` من الشكل الجديد عادي.
- كود QR بيتولد على الموبايل من `public/qrcode.js` (مكتبة qrcode-generator، رخصة MIT) — مفيش أي خدمة خارجية ولا API key.
