# Network Search Tool

أداة بسيطة لبحث واستكشاف الشبكات التي تملكها أو لديك تصريح باختبارها.
تعمل بلغة Python وبدون أي مكتبات خارجية.

A small, dependency-free Python CLI for exploring networks you own or are
authorized to test.

## Features / المميزات

- اكتشاف الأجهزة التي تستجيب داخل شبكة محلية
- WHOIS/RDAP وبحث DNS والبحث العكسي ومعرفة الدولة من IP
- Ping وTraceroute وفحص منافذ TCP والبروكسي
- قياس سرعة التحميل في نسخة المتصفح
- حاسبة الشبكة وقناع الشبكة ومحول الوحدات
- عرض اسم الجهاز وعنوان IP المحلي
- إخراج النتائج بصيغة JSON
- واجهة ويب عربية سهلة الاستخدام

## Requirements / المتطلبات

- Python 3.10 or newer

## Browser version / نسخة المتصفح

نسخة المتصفح العامة متاحة عبر GitHub Pages:

https://ns8nwu6w.github.io/network-search-tool/

تعمل هذه النسخة مباشرة من المتصفح لبحث WHOIS وDNS والبحث العكسي ومعلومات
IP والدولة وPing لمواقع الويب وقياس سرعة التحميل وحاسبات الشبكات.
اكتشاف الشبكة المحلية وTraceroute وفحص المنافذ الداخلية والبروكسي تحتاج
النسخة المحلية، لأن المتصفح يمنع الصفحات العامة من الوصول إلى الشبكات الخاصة.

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

WHOIS, ping, traceroute, reverse lookup, and country lookup:

```bash
python3 network_search.py whois example.com
python3 network_search.py ping 192.168.1.1
python3 network_search.py traceroute example.com
python3 network_search.py reverse 8.8.8.8
python3 network_search.py country 8.8.8.8
```

Network calculators and proxy check:

```bash
python3 network_search.py subnet 192.168.1.0/24
python3 network_search.py mask /24
python3 network_search.py convert 100 Mbps
python3 network_search.py proxy-check http://127.0.0.1:8080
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
