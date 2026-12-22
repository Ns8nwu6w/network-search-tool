const statusElement = document.querySelector("#status");
const outputElement = document.querySelector("#output");
const buttons = [...document.querySelectorAll("button[data-action]")];


const labels = {
  input: "المدخل", type: "النوع", ip: "عنوان IP", public_ip: "IP العام",
  hostname: "اسم الجهاز", reverse_dns: "البحث العكسي", reverse_dns_name: "اسم البحث العكسي",
  ptr_records: "سجلات PTR", dns: "سجلات DNS", ip_info: "معلومات IP", rdap: "بيانات WHOIS",
  object_class: "نوع الكائن", handle: "المعرّف", name: "الاسم", status: "الحالة",
  start_address: "بداية النطاق", end_address: "نهاية النطاق", country: "الدولة",
  country_code: "رمز الدولة", region: "المنطقة", city: "المدينة", isp: "مزود الإنترنت",
  organization: "المنظمة", asn: "رقم ASN", events: "التواريخ", entities: "الجهات",
  nameservers: "خوادم الأسماء", links: "الروابط", roles: "الأدوار", registration: "تاريخ التسجيل",
  expiration: "تاريخ الانتهاء", "last changed": "آخر تغيير", "last update of RDAP database": "آخر تحديث لقاعدة RDAP",
  url: "الرابط", reachable_from_browser: "يمكن الوصول من المتصفح", reachable: "متصل",
  response_time_ms: "زمن الاستجابة (مللي ثانية)", average_response_time_ms: "متوسط زمن الاستجابة (مللي ثانية)",
  attempts: "المحاولات", attempt: "المحاولة", successful: "الناجحة", failed: "الفاشلة",
  target: "الهدف", note: "ملاحظة", error: "الخطأ", online: "متصل بالإنترنت",
  connection_type: "نوع الاتصال", downlink_mbps: "سرعة الاتصال التقريبية (Mbps)",
  language: "اللغة", platform: "المنصة", downloaded_bytes: "البيانات المنزلة (بايت)",
  duration_seconds: "المدة (ثانية)", download_mbps: "سرعة التحميل (Mbps)",
  download_megabytes_per_second: "سرعة التحميل (MB/s)", server: "الخادم",
  cidr: "الشبكة", network_address: "عنوان الشبكة", broadcast_address: "عنوان البث",
  subnet_mask: "قناع الشبكة", wildcard_mask: "القناع العكسي", first_usable: "أول عنوان قابل للاستخدام",
  last_usable: "آخر عنوان قابل للاستخدام", total_addresses: "إجمالي العناوين",
  usable_hosts: "الأجهزة القابلة للاستخدام", prefix: "البادئة", bits: "بت", bytes: "بايت",
  kilobytes_kb: "كيلوبايت KB", megabytes_mb: "ميغابايت MB", gigabytes_gb: "غيغابايت GB",
  terabytes_tb: "تيرابايت TB", megabits_per_second_if_speed: "ميغابت/ثانية إذا كانت سرعة",
  local_version: "تشغيل النسخة المحلية", local_url: "رابط النسخة المحلية", features: "المزايا",
  host: "الجهاز", port: "المنفذ", open: "مفتوح", service: "الخدمة", proxy: "البروكسي",
  working: "يعمل", final_url: "الرابط النهائي", completed: "اكتمل", output: "الناتج",
  is_private: "خاص", is_loopback: "محلي Loopback", is_multicast: "بث متعدد", is_reserved: "محجوز",
  success: "ناجح", data: "البيانات", ttl: "TTL", ipv4: "IPv4", ipv6: "IPv6",
  local_ip: "IP المحلي", addresses: "العناوين", reverse_pointer: "مؤشر البحث العكسي",
  original_cidr: "الشبكة الأصلية", new_prefix: "البادئة الجديدة", subnet_count: "عدد الشبكات الفرعية",
  subnets: "الشبكات الفرعية", input_networks: "الشبكات المدخلة", merged_count: "العدد بعد الدمج",
  merged_networks: "الشبكات المدمجة", mac: "عنوان MAC", oui: "بادئة OUI", vendor: "المصنّع",
  is_multicast: "بث متعدد", is_locally_administered: "مُدار محليًا", domain: "النطاق",
  security_score: "درجة الأمان", grade: "التقدير", spf: "SPF", dmarc: "DMARC", caa: "CAA",
  dnssec_present: "DNSSEC موجود", mx: "سجلات MX", records: "السجلات", findings: "الملاحظات والتوصيات"
};

let lastResultText = "";

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[char]));
}

function formatValue(value) {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "boolean") return value ? "نعم" : "لا";
  if (typeof value === "number") return value.toLocaleString("ar-SA", { maximumFractionDigits: 6 });
  return String(value);
}

function renderValue(value) {
  if (Array.isArray(value)) {
    if (!value.length) return '<span class="empty-value">لا توجد بيانات</span>';
    if (value.every((item) => item === null || typeof item !== "object")) {
      return `<ul class="result-list">${value.map((item) => `<li dir="auto">${escapeHtml(formatValue(item))}</li>`).join("")}</ul>`;
    }
    return value.map((item, index) => `
      <div class="result-group"><div class="result-group-title">${index + 1}</div>${renderValue(item)}</div>`).join("");
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value).filter(([, item]) =>
      !(Array.isArray(item) && item.length === 0));
    if (!entries.length) return '<span class="empty-value">لا توجد بيانات</span>';
    return `<div class="result-rows">${entries.map(([key, item]) => `
      <div class="result-row">
        <div class="result-key">${escapeHtml(labels[key] || key)}</div>
        <div class="result-value" dir="auto">${renderValue(item)}</div>
      </div>`).join("")}</div>`;
  }
  return `<span dir="auto">${escapeHtml(formatValue(value))}</span>`;
}

function showResult(result) {
  lastResultText = JSON.stringify(result, null, 2);
  outputElement.innerHTML = renderValue(result);
  document.querySelector("#results").scrollIntoView({ behavior: "smooth", block: "start" });
}

function clearResult() {
  lastResultText = "";
  outputElement.innerHTML = "";
}

function setLoading(isLoading) {
  buttons.forEach((button) => {
    button.disabled = isLoading;
  });
}

function showStatus(message, type = "") {
  statusElement.textContent = message;
  statusElement.className = `status ${type}`.trim();
}

function value(selector) {
  return document.querySelector(selector).value.trim();
}

function isIpv4(value) {
  const parts = value.split(".");
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function isIp(value) {
  return isIpv4(value) || value.includes(":");
}

function reverseDnsName(ip) {
  if (!isIpv4(ip)) return null;
  return `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, { cache: "no-store", ...options });
  if (!response.ok) throw new Error(`طلب الشبكة فشل (${response.status}).`);
  return response.json();
}

async function dnsQuery(name, type) {
  const params = new URLSearchParams({ name, type });
  const payload = await fetchJson(`https://cloudflare-dns.com/dns-query?${params}`, {
    headers: { accept: "application/dns-json" },
  });
  return (payload.Answer || []).map((answer) => ({
    name: answer.name,
    type: answer.type,
    ttl: answer.TTL,
    data: answer.data,
  }));
}

async function lookup(target) {
  if (!isIp(target)) target = normalizeTarget(target);
  if (!target) throw new Error("أدخل اسم نطاق أو عنوان IP أولًا.");

  if (isIp(target)) {
    const [ipInfo, ptr] = await Promise.allSettled([
      fetchJson(`https://ipwho.is/${encodeURIComponent(target)}`),
      reverseDnsName(target) ? dnsQuery(reverseDnsName(target), "PTR") : Promise.resolve([]),
    ]);
    return {
      input: target,
      type: target.includes(":") ? "IPv6" : "IPv4",
      reverse_dns: ptr.status === "fulfilled" ? ptr.value : [],
      ip_info: ipInfo.status === "fulfilled" ? ipInfo.value : null,
    };
  }

  const types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"];
  const entries = await Promise.all(
    types.map(async (type) => [type, await dnsQuery(target, type).catch(() => [])]),
  );
  return {
    input: target,
    type: "hostname",
    dns: Object.fromEntries(entries),
  };
}

async function connectionInfo() {
  const [publicIp, ipInfo] = await Promise.allSettled([
    fetchJson("https://api.ipify.org?format=json"),
    fetchJson("https://ipwho.is/"),
  ]);
  const connection = navigator.connection || {};
  return {
    public_ip: publicIp.status === "fulfilled" ? publicIp.value.ip : null,
    ip_info: ipInfo.status === "fulfilled" ? ipInfo.value : null,
    online: navigator.onLine,
    connection_type: connection.effectiveType || null,
    downlink_mbps: connection.downlink || null,
    language: navigator.language,
    platform: navigator.platform,
  };
}

async function checkWebsite(target) {
  if (!target) throw new Error("أدخل رابط الموقع أو اسم النطاق أولًا.");
  const url = new URL(/^https?:\/\//i.test(target) ? target : `https://${target}`);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  const started = performance.now();

  try {
    await fetch(url.href, {
      method: "GET",
      mode: "no-cors",
      cache: "no-store",
      signal: controller.signal,
    });
    return {
      url: url.href,
      reachable_from_browser: true,
      response_time_ms: Math.round(performance.now() - started),
      note: "المتصفح وصل إلى الخادم. لا يمكن قراءة حالة HTTP الدقيقة بسبب قيود CORS.",
    };
  } catch (error) {
    return {
      url: url.href,
      reachable_from_browser: false,
      response_time_ms: Math.round(performance.now() - started),
      error: error.name === "AbortError" ? "انتهت مهلة الاتصال." : "تعذر الوصول من المتصفح.",
    };
  } finally {
    clearTimeout(timeout);
  }
}

function summarizeRdap(payload) {
  const events = Object.fromEntries(
    (payload.events || []).map((event) => [event.eventAction, event.eventDate]),
  );
  const entities = (payload.entities || []).map((entity) => {
    const vcard = entity.vcardArray?.[1] || [];
    const name = vcard.find((item) => item[0] === "fn")?.[3] || null;
    return { handle: entity.handle || null, roles: entity.roles || [], name };
  });
  return {
    object_class: payload.objectClassName || null,
    handle: payload.handle || null,
    name: payload.ldhName || payload.name || null,
    status: payload.status || [],
    start_address: payload.startAddress || null,
    end_address: payload.endAddress || null,
    country: payload.country || null,
    events,
    entities,
    nameservers: (payload.nameservers || []).map((server) => server.ldhName),
    links: (payload.links || []).map((link) => link.href),
  };
}

function normalizeTarget(target) {
  const cleaned = String(target || "").trim();
  try {
    return new URL(/^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`).hostname;
  } catch {
    return cleaned.replace(/^https?:\/\//i, "").split("/")[0];
  }
}

async function whois(target) {
  target = normalizeTarget(target);
  if (!target) throw new Error("أدخل اسم نطاق أو عنوان IP أولًا.");
  const kind = isIp(target) ? "ip" : "domain";
  const payload = await fetchJson(`https://rdap.org/${kind}/${encodeURIComponent(target)}`);
  return { input: target, type: kind, rdap: summarizeRdap(payload) };
}

async function reverseLookup(ip) {
  if (!isIpv4(ip)) throw new Error("أدخل عنوان IPv4 صحيحًا للبحث العكسي.");
  const records = await dnsQuery(reverseDnsName(ip), "PTR");
  return { ip, reverse_dns_name: reverseDnsName(ip), ptr_records: records };
}

async function countryByIp(ip) {
  if (!isIp(ip)) throw new Error("أدخل عنوان IP صحيحًا.");
  const info = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`);
  return {
    ip,
    success: info.success,
    country: info.country || null,
    country_code: info.country_code || null,
    region: info.region || null,
    city: info.city || null,
    isp: info.connection?.isp || null,
    organization: info.connection?.org || null,
    asn: info.connection?.asn || null,
  };
}

async function pingWebsite(target) {
  if (!target) throw new Error("أدخل رابط الموقع أو اسم النطاق أولًا.");
  const attempts = [];
  for (let index = 0; index < 4; index += 1) {
    const result = await checkWebsite(target);
    attempts.push({
      attempt: index + 1,
      reachable: result.reachable_from_browser,
      response_time_ms: result.response_time_ms,
    });
  }
  const successful = attempts.filter((attempt) => attempt.reachable);
  const average = successful.length
    ? Math.round(successful.reduce((sum, attempt) => sum + attempt.response_time_ms, 0) / successful.length)
    : null;
  return {
    target,
    type: "browser HTTPS ping (not ICMP)",
    attempts,
    successful: successful.length,
    failed: attempts.length - successful.length,
    average_response_time_ms: average,
  };
}

async function bandwidthTest() {
  const bytes = 5_000_000;
  const started = performance.now();
  const response = await fetch(`https://speed.cloudflare.com/__down?bytes=${bytes}`, {
    cache: "no-store",
  });
  if (!response.ok) throw new Error(`فشل اختبار السرعة (${response.status}).`);
  const data = await response.arrayBuffer();
  const seconds = (performance.now() - started) / 1000;
  const megabits = (data.byteLength * 8) / 1_000_000;
  return {
    downloaded_bytes: data.byteLength,
    duration_seconds: Number(seconds.toFixed(2)),
    download_mbps: Number((megabits / seconds).toFixed(2)),
    download_megabytes_per_second: Number((data.byteLength / 1_000_000 / seconds).toFixed(2)),
    server: "Cloudflare",
  };
}

function ipv4ToInt(ip) {
  if (!isIpv4(ip)) throw new Error("أدخل عنوان IPv4 صحيحًا.");
  return ip.split(".").reduce((result, part) => ((result << 8) + Number(part)) >>> 0, 0);
}

function intToIpv4(value) {
  return [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join(".");
}

function prefixToMask(prefix) {
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new Error("البادئة يجب أن تكون بين 0 و32.");
  }
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

function maskToPrefix(mask) {
  const value = ipv4ToInt(mask);
  const binary = value.toString(2).padStart(32, "0");
  if (!/^1*0*$/.test(binary)) throw new Error("قناع الشبكة غير صحيح.");
  return binary.indexOf("0") === -1 ? 32 : binary.indexOf("0");
}

function networkCalculator(cidr) {
  const [ip, prefixText, ...extra] = cidr.split("/");
  if (!ip || prefixText === undefined || extra.length) {
    throw new Error("أدخل الشبكة بصيغة CIDR، مثل 192.168.1.0/24.");
  }
  const prefix = Number(prefixText);
  const mask = prefixToMask(prefix);
  const network = (ipv4ToInt(ip) & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const total = 2 ** (32 - prefix);
  const usable = prefix >= 31 ? total : total - 2;
  return {
    cidr: `${intToIpv4(network)}/${prefix}`,
    network_address: intToIpv4(network),
    broadcast_address: intToIpv4(broadcast),
    subnet_mask: intToIpv4(mask),
    wildcard_mask: intToIpv4(~mask >>> 0),
    first_usable: intToIpv4(prefix >= 31 ? network : network + 1),
    last_usable: intToIpv4(prefix >= 31 ? broadcast : broadcast - 1),
    total_addresses: total,
    usable_hosts: usable,
  };
}

function maskCalculator(input) {
  if (!input) throw new Error("أدخل البادئة أو قناع الشبكة.");
  const prefix = input.startsWith("/") || /^\d+$/.test(input)
    ? Number(input.replace("/", ""))
    : maskToPrefix(input);
  const mask = prefixToMask(prefix);
  const total = 2 ** (32 - prefix);
  return {
    prefix: `/${prefix}`,
    subnet_mask: intToIpv4(mask),
    wildcard_mask: intToIpv4(~mask >>> 0),
    total_addresses: total,
    usable_hosts: prefix >= 31 ? total : total - 2,
  };
}

function unitConverter(input) {
  const match = input.trim().match(/^([\d.]+)\s*([a-zA-Z]+)$/);
  if (!match) throw new Error("اكتب القيمة والوحدة، مثل 100 Mbps أو 2 GB.");
  const amount = Number(match[1]);
  const unit = match[2].toLowerCase();
  const units = {
    bit: 1, bits: 1, b: 8, byte: 8, bytes: 8,
    kb: 8_000, mb: 8_000_000, gb: 8_000_000_000, tb: 8_000_000_000_000,
    kib: 8_192, mib: 8_388_608, gib: 8_589_934_592, tib: 8_796_093_022_208,
    kbps: 1_000, mbps: 1_000_000, gbps: 1_000_000_000,
  };
  if (!(unit in units) || !Number.isFinite(amount)) {
    throw new Error("الوحدة غير مدعومة. جرّب bit أو B أو KB أو MB أو GB أو Mbps.");
  }
  const bits = amount * units[unit];
  return {
    input,
    bits,
    bytes: bits / 8,
    kilobytes_kb: bits / 8_000,
    megabytes_mb: bits / 8_000_000,
    gigabytes_gb: bits / 8_000_000_000,
    terabytes_tb: bits / 8_000_000_000_000,
    megabits_per_second_if_speed: bits / 1_000_000,
  };
}

function splitSubnet(cidr, splitValue) {
  const base = networkCalculator(cidr);
  const prefix = Number(base.cidr.split("/")[1]);
  const networkInt = ipv4ToInt(base.network_address);
  let newPrefix;
  if (String(splitValue || "4").startsWith("/")) {
    newPrefix = Number(String(splitValue).slice(1));
  } else {
    const count = Number(splitValue || 4);
    if (!Number.isInteger(count) || count < 1 || count > 256) {
      throw new Error("عدد الشبكات يجب أن يكون بين 1 و256.");
    }
    newPrefix = prefix + (count > 1 ? Math.ceil(Math.log2(count)) : 0);
  }
  if (!Number.isInteger(newPrefix) || newPrefix < prefix || newPrefix > 32) {
    throw new Error(`البادئة الجديدة يجب أن تكون بين /${prefix} و/32.`);
  }
  const subnetCount = 2 ** (newPrefix - prefix);
  if (subnetCount > 256) throw new Error("هذا ينتج أكثر من 256 شبكة فرعية؛ استخدم بادئة أصغر.");
  const size = 2 ** (32 - newPrefix);
  const subnets = Array.from({ length: subnetCount }, (_, index) =>
    networkCalculator(`${intToIpv4((networkInt + index * size) >>> 0)}/${newPrefix}`));
  return { original_cidr: base.cidr, new_prefix: `/${newPrefix}`, subnet_count: subnetCount, subnets };
}

function mergeNetworks(input) {
  const parts = String(input || "").replaceAll(",", " ").split(/\s+/).filter(Boolean);
  if (!parts.length) throw new Error("أدخل شبكات CIDR مفصولة بمسافات أو فواصل.");
  let ranges = parts.map((part) => {
    const info = networkCalculator(part);
    const start = ipv4ToInt(info.network_address);
    return { start, end: start + info.total_addresses - 1, cidr: info.cidr };
  }).sort((a, b) => a.start - b.start);
  // Merge overlapping/adjacent ranges, then decompose into CIDR blocks.
  const mergedRanges = [];
  for (const range of ranges) {
    const last = mergedRanges[mergedRanges.length - 1];
    if (last && range.start <= last.end + 1) last.end = Math.max(last.end, range.end);
    else mergedRanges.push({ ...range });
  }
  const merged = [];
  for (const range of mergedRanges) {
    let start = range.start;
    while (start <= range.end) {
      let maxSize = start === 0 ? 2 ** 32 : (start & -start) >>> 0;
      if (maxSize === 0) maxSize = 2 ** 32;
      while (start + maxSize - 1 > range.end) maxSize /= 2;
      const prefix = 32 - Math.log2(maxSize);
      merged.push(`${intToIpv4(start >>> 0)}/${prefix}`);
      start += maxSize;
    }
  }
  return {
    input_networks: ranges.map((range) => range.cidr),
    merged_count: merged.length,
    merged_networks: merged,
    total_addresses: mergedRanges.reduce((sum, range) => sum + (range.end - range.start + 1), 0),
  };
}

const MAC_VENDORS = {
  "000C29": "VMware", "005056": "VMware", "080027": "Oracle VirtualBox",
  "00155D": "Microsoft Hyper-V", "525400": "QEMU/KVM",
  "B827EB": "Raspberry Pi Foundation", "DCA632": "Raspberry Pi Foundation",
  "240AC4": "Espressif (ESP32/ESP8266)", "3C71BF": "Espressif (ESP32/ESP8266)",
  "001A2B": "Cisco", "000142": "Cisco", "F866F2": "Cisco",
  "001E58": "D-Link", "1C7EE5": "D-Link", "0026B9": "Dell", "F8BC12": "Dell",
  "001E0B": "Hewlett Packard", "3C52A1": "HP", "001E67": "Intel", "0024D7": "Intel",
  "0015E9": "Ubiquiti", "0418D6": "Ubiquiti", "24A43C": "Ubiquiti",
  "4C5E0C": "MikroTik", "6C3B6B": "MikroTik", "001D0F": "TP-Link",
  "50C7BF": "TP-Link", "A0F3C1": "TP-Link", "001E10": "Huawei",
  "286ED4": "Huawei", "0017C2": "Netgear", "20E52A": "Netgear",
  "3C0754": "Apple", "A8667F": "Apple", "F0D1A9": "Apple", "28CFDA": "Apple",
  "001632": "Samsung", "5C3C27": "Samsung", "E8508B": "Samsung",
  "64B310": "Xiaomi", "286C07": "Xiaomi", "34CE00": "Xiaomi",
  "001A11": "Google", "F4F5D8": "Google", "0017FA": "Microsoft",
  "281878": "Microsoft", "FC65DE": "Amazon", "44650D": "Amazon",
  "000E58": "Sonos", "0017F0": "Sony", "0024BE": "Sony",
  "001A80": "LG Electronics", "64BC0C": "LG Electronics",
};

function macVendor(mac) {
  const cleaned = String(mac || "").replace(/[^0-9A-Fa-f]/g, "").toUpperCase();
  if (cleaned.length !== 12) throw new Error("أدخل عنوان MAC صحيحًا، مثل AA:BB:CC:DD:EE:FF.");
  const normalized = cleaned.match(/.{2}/g).join(":");
  const oui = cleaned.slice(0, 6);
  const firstOctet = parseInt(cleaned.slice(0, 2), 16);
  return {
    mac: normalized,
    oui,
    vendor: MAC_VENDORS[oui] || null,
    is_multicast: Boolean(firstOctet & 1),
    is_locally_administered: Boolean(firstOctet & 2),
    note: MAC_VENDORS[oui] ? null : "المصنّع غير موجود في الجدول المحلي الصغير؛ لم يتم التخمين.",
  };
}

async function dnsSecurity(domain) {
  domain = normalizeTarget(domain);
  if (!domain || isIp(domain)) throw new Error("أدخل اسم نطاق صحيحًا لفحص أمان DNS.");
  const queries = [
    ["A", domain, "A"], ["AAAA", domain, "AAAA"], ["MX", domain, "MX"],
    ["NS", domain, "NS"], ["TXT", domain, "TXT"], ["CAA", domain, "CAA"],
    ["DS", domain, "DS"], ["DNSKEY", domain, "DNSKEY"], ["DMARC", `_dmarc.${domain}`, "TXT"],
  ];
  const records = {};
  await Promise.all(queries.map(async ([key, name, type]) => {
    records[key] = await dnsQuery(name, type).catch(() => []);
  }));
  const texts = (key) => (records[key] || []).map((item) => String(item.data || "").replace(/^"|"$/g, ""));
  const spf = texts("TXT").filter((value) => value.toLowerCase().startsWith("v=spf1"));
  const dmarc = texts("DMARC").filter((value) => value.toLowerCase().startsWith("v=dmarc1"));
  const caa = texts("CAA");
  const findings = [];
  let score = 0;
  if (spf.length) {
    score += 25;
    if (spf[0].includes("+all")) { findings.push("SPF يستخدم +all ويسمح لأي أحد بالإرسال باسم النطاق؛ غيّره إلى -all أو ~all."); score -= 15; }
    else if (spf[0].includes("?all")) { findings.push("SPF يستخدم ?all المحايد؛ فضّل -all أو ~all."); score -= 5; }
  } else findings.push("لا يوجد سجل SPF؛ أضفه لتقليل انتحال البريد.");
  if (dmarc.length) {
    score += 30;
    if (/\bp=none/i.test(dmarc[0])) { findings.push("سياسة DMARC هي p=none للمراقبة فقط؛ انتقل إلى quarantine/reject عند الجاهزية."); score -= 10; }
    if (!dmarc[0].includes("rua=")) findings.push("DMARC بلا عنوان تقارير rua؛ أضفه لاستلام التقارير.");
  } else findings.push("لا يوجد سجل DMARC عند _dmarc؛ أضفه لحماية النطاق من الانتحال.");
  if (caa.length) score += 20;
  else findings.push("لا يوجد سجل CAA؛ أضفه للتحكم بجهات إصدار الشهادات.");
  const dnssec = Boolean(records.DS?.length || records.DNSKEY?.length);
  if (dnssec) score += 15;
  else findings.push("لا توجد سجلات DNSSEC؛ فعّلها عند المسجّل إن كانت مدعومة.");
  if (records.MX?.length) score += 10;
  else findings.push("لا توجد سجلات MX؛ هذا طبيعي فقط إن كان النطاق لا يستقبل بريدًا.");
  score = Math.max(0, Math.min(100, score));
  return {
    domain, security_score: score,
    grade: score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F",
    spf, dmarc, caa, dnssec_present: dnssec, mx: texts("MX"),
    findings: findings.length ? findings : ["سجلات أمان DNS مكتملة في هذا الفحص الأساسي."],
    records,
  };
}


async function run(action) {
  setLoading(true);
  clearResult();
  showStatus("جارٍ التنفيذ…");

  try {
    let result;
    if (action === "info") result = await connectionInfo();
    else if (action === "whois") result = await whois(value("#whois-target"));
    else if (action === "lookup") result = await lookup(value("#lookup-target"));
    else if (action === "reverse") result = await reverseLookup(value("#reverse-target"));
    else if (action === "country") result = await countryByIp(value("#country-target"));
    else if (action === "ping") result = await pingWebsite(value("#ping-target"));
    else if (action === "website") result = await checkWebsite(value("#website-target"));
    else if (action === "bandwidth") result = await bandwidthTest();
    else if (action === "network") result = networkCalculator(value("#network-cidr"));
    else if (action === "mask") result = maskCalculator(value("#mask-value"));
    else if (action === "units") result = unitConverter(value("#unit-value"));
    else if (action === "dns-security") result = await dnsSecurity(value("#dnssec-target"));
    else if (action === "split") result = splitSubnet(value("#split-cidr"), value("#split-value"));
    else if (action === "merge") result = mergeNetworks(value("#merge-value"));
    else if (action === "mac") result = macVendor(value("#mac-target"));
    else if (action === "local") {
      result = {
        local_version: "python3 gui.py",
        local_url: "http://127.0.0.1:8000",
        features: [
          "تقرير استطلاع شامل مع درجة تعرّض وتوصيات",
          "اكتشاف أجهزة الشبكة المحلية",
          "Ping وTraceroute",
          "فحص منافذ TCP مع البانر وتصنيف المخاطر والبروكسي",
          "فحص شهادة TLS وترويسات أمان HTTP",
          "Wake-on-LAN لإيقاظ أجهزتك",
          "WHOIS وبحث IP وDNS وأمان DNS",
          "تقسيم ودمج الشبكات وحاسبات القناع والوحدات",
        ],
      };
    }

    showResult(result);
    showStatus("اكتملت العملية بنجاح.", "success");
  } catch (error) {
    showStatus(error.message || "حدث خطأ غير متوقع.", "error");
  } finally {
    setLoading(false);
  }
}

buttons.forEach((button) => {
  button.addEventListener("click", () => run(button.dataset.action));
});

document.querySelector("#clear-results").addEventListener("click", () => {
  clearResult();
  showStatus("اختر عملية للبدء.");
});

document.querySelectorAll("input").forEach((input) => {
  input.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    const button = input.closest(".card")?.querySelector("button[data-action]");
    if (button) run(button.dataset.action);
  });
});


document.querySelector("#copy-results")?.addEventListener("click", async () => {
  if (!lastResultText) {
    showStatus("لا توجد نتيجة لنسخها بعد.", "error");
    return;
  }
  try {
    await navigator.clipboard.writeText(lastResultText);
    showStatus("تم نسخ النتيجة.", "success");
  } catch {
    showStatus("تعذر النسخ من المتصفح.", "error");
  }
});

// Keep only the intended value in each field. This removes whole-page text
// that some mobile browsers/clipboards append when pasting a URL.
function cleanFieldValue(input) {
  const raw = input.value || "";
  let cleaned = raw.replace(/[\r\n\t]+/g, " ").trim();

  if (input.id === "unit-value") {
    const match = cleaned.match(/[\d.]+\s*(?:bit|bits|byte|bytes|kb|mb|gb|tb|kib|mib|gib|tib|kbps|mbps|gbps|b)\b/i);
    if (match) cleaned = match[0];
  } else if (input.id === "mask-value") {
    const match = cleaned.match(/\/?\d{1,2}\b|\d{1,3}(?:\.\d{1,3}){3}/);
    if (match) cleaned = match[0];
  } else if (input.id === "mac-target") {
    const match = cleaned.match(/(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}/);
    if (match) cleaned = match[0];
    else cleaned = cleaned.replace(/[^0-9A-Fa-f:-]/g, "");
  } else if (input.id === "merge-value") {
    cleaned = cleaned.replace(/[^0-9./, ]/g, " ").replace(/\s+/g, " ").trim();
  } else if (input.id === "split-value") {
    const match = cleaned.match(/\/?\d{1,3}/);
    if (match) cleaned = match[0];
  } else if (input.id === "network-cidr" || input.id === "discover-network" || input.id === "split-cidr") {
    const match = cleaned.match(/\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}/);
    if (match) cleaned = match[0];
  } else if (input.id === "ports-list") {
    cleaned = cleaned.replace(/[^0-9,\- ]/g, "").trim();
  } else {
    const match = cleaned.match(/https?:\/\/[^\s\u0600-\u06FF]+|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?:\/[^\s\u0600-\u06FF]*)?|\d{1,3}(?:\.\d{1,3}){3}/i);
    if (match) {
      cleaned = match[0].replace(/[،؛,.]+$/, "");
    } else {
      // While typing a partial domain, drop Arabic/page text immediately.
      cleaned = cleaned.replace(/[\u0600-\u06FF]+/g, "").replace(/\s+/g, "");
    }
  }

  cleaned = cleaned.slice(0, 253);
  if (cleaned !== raw) input.value = cleaned;
  return cleaned;
}

document.querySelectorAll("input").forEach((input) => {
  input.maxLength = 253;
  const clearButton = document.createElement("button");
  clearButton.type = "button";
  clearButton.className = "secondary clear-input";
  clearButton.textContent = "مسح الخانة";
  const label = input.closest("label");
  (label || input).insertAdjacentElement("afterend", clearButton);
  clearButton.addEventListener("click", (event) => {
    event.preventDefault();
    event.stopPropagation();
    input.value = "";
    input.focus();
    showStatus("تم مسح الخانة.");
  });

  input.addEventListener("paste", (event) => {
    const text = event.clipboardData?.getData("text") || "";
    if (text.length > 80 || /[\r\n\u0600-\u06FF]/.test(text)) {
      event.preventDefault();
      input.value = text;
      cleanFieldValue(input);
      showStatus("تم تنظيف النص الملصوق والإبقاء على الرابط أو IP فقط.");
    }
  });

  input.addEventListener("input", () => cleanFieldValue(input));
  input.addEventListener("change", () => cleanFieldValue(input));
});

function downloadResult(format) {
  if (!lastResultText) {
    showStatus("لا توجد نتيجة لتصديرها بعد.", "error");
    return;
  }
  let content = lastResultText;
  if (format === "csv") {
    const rows = [["key", "value"]];
    const walk = (item, prefix) => {
      if (item && typeof item === "object" && !Array.isArray(item)) {
        Object.entries(item).forEach(([key, val]) => walk(val, prefix ? `${prefix}.${key}` : key));
      } else if (Array.isArray(item) && item.length && item.every((x) => x && typeof x === "object")) {
        item.forEach((val, index) => walk(val, `${prefix}[${index}]`));
      } else {
        rows.push([prefix, Array.isArray(item) ? item.join("; ") : String(item ?? "")]);
      }
    };
    walk(JSON.parse(lastResultText), "");
    content = "\ufeff" + rows.map((row) => row.map((cell) => `"${String(cell).replaceAll('"', '""')}"`).join(",")).join("\n");
  }
  const blob = new Blob([content], { type: format === "csv" ? "text/csv;charset=utf-8" : "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `network-report.${format}`;
  link.click();
  URL.revokeObjectURL(link.href);
  showStatus(`تم تصدير النتيجة بصيغة ${format.toUpperCase()}.`, "success");
}
document.querySelector("#export-json")?.addEventListener("click", () => downloadResult("json"));
document.querySelector("#export-csv")?.addEventListener("click", () => downloadResult("csv"));
