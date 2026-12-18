# Network Search Tool

أداة بسيطة لبحث واستكشاف الشبكات التي تملكها أو لديك تصريح باختبارها.
تعمل بلغة Python وبدون أي مكتبات خارجية.

A small, dependency-free Python CLI for exploring networks you own or are
authorized to test.

## Features / المميزات

- اكتشاف الأجهزة التي تستجيب داخل شبكة محلية
- البحث عن معلومات اسم النطاق أو عنوان IP
- فحص منافذ TCP الشائعة أو منافذ محددة
- عرض اسم الجهاز وعنوان IP المحلي
- إخراج النتائج بصيغة JSON
- واجهة ويب عربية سهلة الاستخدام

## Requirements / المتطلبات

- Python 3.10 or newer

## Browser version / نسخة المتصفح

نسخة المتصفح العامة متاحة عبر GitHub Pages:

https://ns8nwu6w.github.io/network-search-tool/

تعمل هذه النسخة مباشرة من المتصفح لبحث DNS ومعلومات IP العامة وفحص وصول
مواقع الويب. اكتشاف الشبكة المحلية وفحص المنافذ الداخلية يحتاجان النسخة
المحلية، لأن المتصفح يمنع الصفحات العامة من الوصول إلى الشبكات الخاصة.

## Graphical interface / الواجهة الرسومية

شغّل الواجهة الرسومية محليًا:

```bash
python3 gui.py
```

ثم افتح الرابط التالي في المتصفح إذا لم يُفتح تلقائيًا:

```text
http://127.0.0.1:8000
```

ملفات الواجهة موجودة في مجلد `web/` ويمكن فتحها وتعديلها في Spck Editor،
لكن عمليات البحث والفحص تحتاج تشغيل `gui.py` لأنه الخادم المحلي الذي ينفذها.

## Command line / سطر الأوامر

Show local device information:

```bash
python3 network_search.py info
```

Look up a hostname or IP address:

```bash
python3 network_search.py lookup example.com
python3 network_search.py lookup 192.168.1.1 --json
```

Discover reachable hosts on your local network:

```bash
python3 network_search.py discover 192.168.1.0/24
```

Check common TCP ports:

```bash
python3 network_search.py ports 192.168.1.1
```

Check specific ports or a range:

```bash
python3 network_search.py ports 192.168.1.1 --ports 22,80,443,8000-8010
```

## Safety / السلامة

استخدم الأداة فقط على الشبكات والأجهزة التي تملكها أو حصلت على إذن صريح
لاختبارها.

Only use this tool on networks and devices you own or have explicit
permission to test.

## Tests

```bash
python3 -m unittest discover -s tests
```
