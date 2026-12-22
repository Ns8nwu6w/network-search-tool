# Network Search Tool — v2.0.0

ترقية دفاعية كبيرة: تقرير استطلاع شامل، بصمة بانر وتصنيف مخاطر المنافذ، فحص TLS وترويسات أمان HTTP وأمان DNS، تقسيم ودمج الشبكات، Wake-on-LAN، مصنّع MAC، جودة Ping، وتصدير JSON/CSV.

أداة بسيطة لبحث واستكشاف الشبكات التي تملكها أو لديك تصريح باختبارها.
تعمل بلغة Python وبدون أي مكتبات خارجية.

A small, dependency-free Python CLI for exploring networks you own or are
authorized to test.

## Features / المميزات

- **تقرير استطلاع شامل** لهدف واحد: بحث + جودة Ping + منافذ وبانر ومخاطر + TLS + ترويسات أمان + أمان DNS، مع درجة تعرّض وتوصيات إصلاح وتصدير JSON/CSV
- اكتشاف الأجهزة التي تستجيب داخل شبكة محلية
- WHOIS/RDAP وبحث DNS والبحث العكسي ومعرفة الدولة من IP
- **أمان DNS**: SPF وDMARC وCAA وDNSSEC وMX مع درجة وتوصيات
- **فحص شهادة TLS**: المُصدِر والأسماء SAN والانتهاء والأيام المتبقية والبروتوكول والتشفير
- **ترويسات أمان HTTP**: HSTS وCSP وX-Frame-Options وغيرها مع درجة/تقدير وفحص أعلام الكوكيز
- Ping مع فقد الحزم والاهتزاز Jitter وجودة الاتصال، وTraceroute
- فحص منافذ TCP مع **بصمة بانر الخدمة وتصنيف مخاطر** (حرج/عالٍ/متوسط/منخفض) وتوصية إغلاق لكل منفذ مكشوف، وفحص البروكسي
- **تقسيم CIDR** إلى شبكات فرعية و**دمج الشبكات** المتجاورة
- **Wake-on-LAN** لإيقاظ أجهزتك و**معرفة مصنّع MAC** دون اتصال
- قياس سرعة التحميل في نسخة المتصفح
- حاسبة الشبكة وقناع الشبكة ومحول الوحدات
- عرض اسم الجهاز وعنوان IP المحلي
- إخراج النتائج بصيغة JSON وتصدير التقارير JSON/CSV
- واجهة ويب عربية سهلة الاستخدام (محلية + نسخة متصفح عامة)

## Requirements / المتطلبات

- Python 3.10 or newer

## Browser version / نسخة المتصفح

نسخة المتصفح العامة متاحة عبر GitHub Pages:

https://ns8nwu6w.github.io/network-search-tool/

تعمل هذه النسخة مباشرة من المتصفح لبحث WHOIS وDNS وأمان DNS والبحث العكسي
ومعلومات IP والدولة وPing لمواقع الويب وقياس سرعة التحميل وتقسيم ودمج
الشبكات ومصنّع MAC وحاسبات الشبكات وتصدير النتائج JSON/CSV.
التقرير الشامل وTLS وترويسات الأمان وبانر المنافذ وWake-on-LAN واكتشاف
الشبكة المحلية وTraceroute وفحص المنافذ الداخلية والبروكسي تحتاج النسخة
المحلية، لأن المتصفح يمنع الصفحات العامة من الوصول إلى الشبكات الخاصة
وقراءة الشهادات والترويسات.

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

Defensive reconnaissance toolkit (v2.0.0):

```bash
# Combined report with exposure score, findings, and JSON/CSV export
python3 network_search.py report example.com
python3 network_search.py report 192.168.1.1 --output report.json
python3 network_search.py report example.com --output report.csv --format csv

# Port scan with service banners and risk classification + export
python3 network_search.py ports 192.168.1.1 --banner
python3 network_search.py ports 192.168.1.1 --banner --output ports.csv --format csv
python3 network_search.py discover 192.168.1.0/24 --output hosts.json

# TLS certificate, HTTP security headers, DNS security records
python3 network_search.py tls example.com
python3 network_search.py headers https://example.com
python3 network_search.py dns-security example.com

# Subnet splitting / merging, MAC vendor, Wake-on-LAN
python3 network_search.py split 192.168.1.0/24 --count 4
python3 network_search.py split 192.168.1.0/24 --prefix 26
python3 network_search.py merge 192.168.1.0/25 192.168.1.128/25
python3 network_search.py mac B8:27:EB:00:00:01
python3 network_search.py wol AA:BB:CC:DD:EE:FF
python3 network_search.py --version
```

## Safety / السلامة

استخدم الأداة فقط على الشبكات والأجهزة التي تملكها أو حصلت على إذن صريح
لاختبارها. هذه أداة دفاعية وإدارية: فحص واستطلاع وتوصيات إصلاح فقط،
ولا تحتوي أي ميزات استغلال ثغرات أو تخمين كلمات مرور أو حجب خدمة
أو إخفاء/تهرب أو اعتراض حركة مرور.

Only use this tool on networks and devices you own or have explicit
permission to test. This is a defensive/administrative toolkit:
auditing and remediation advice only — no exploitation, password
guessing, denial of service, evasion, or traffic interception.

Feature ideas were inspired by well-known network tools (Nmap's service
detection, Angry IP Scanner's MAC/vendor columns and CSV export, Fing's
open-port security posture, LibreNMS-style inventory/alerting, and
TLS/DNS/header checkers); all code here is original.

## Tests

```bash
python3 -m unittest discover -s tests
```
