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
  local_ip: "IP المحلي", addresses: "العناوين", reverse_pointer: "مؤشر البحث العكسي"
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
    else if (action === "local") {
      result = {
        local_version: "python3 gui.py",
        local_url: "http://127.0.0.1:8000",
        features: [
          "اكتشاف أجهزة الشبكة المحلية",
          "Ping وTraceroute",
          "فحص منافذ TCP والبروكسي",
          "WHOIS وبحث IP وDNS",
          "حاسبات الشبكة والقناع والوحدات",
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
  } else if (input.id === "network-cidr" || input.id === "discover-network") {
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
