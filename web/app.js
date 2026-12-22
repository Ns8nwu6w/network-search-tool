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
  banner: "بصمة الخدمة Banner", risk_level: "مستوى الخطر", risk_reason: "سبب الخطر",
  recommendation: "التوصية", packet_loss_percent: "فقد الحزم %", min_response_time_ms: "أقل زمن استجابة (ms)",
  max_response_time_ms: "أعلى زمن استجابة (ms)", jitter_ms: "الاهتزاز Jitter (ms)", quality: "جودة الاتصال",
  original_cidr: "الشبكة الأصلية", new_prefix: "البادئة الجديدة", subnet_count: "عدد الشبكات الفرعية",
  subnets: "الشبكات الفرعية", input_networks: "الشبكات المدخلة", merged_count: "العدد بعد الدمج",
  merged_networks: "الشبكات المدمجة", mac: "عنوان MAC", oui: "بادئة OUI", vendor: "المصنّع",
  is_multicast: "بث متعدد", is_locally_administered: "مُدار محليًا", broadcast: "عنوان البث",
  packet_bytes: "حجم الحزمة (بايت)", sent: "تم الإرسال", tls_ok: "TLS يعمل", protocol: "البروتوكول",
  cipher: "التشفير", cipher_bits: "بتات التشفير", subject: "الموضوع", issuer: "المُصدِر",
  san_dns_names: "أسماء الشهادة SAN", valid_from: "صالحة من", valid_until: "صالحة حتى",
  days_remaining: "الأيام المتبقية", findings: "الملاحظات والتوصيات", security_score: "درجة الأمان",
  grade: "التقدير", present_headers: "الترويسات الموجودة", missing_headers: "الترويسات المفقودة",
  final_url: "الرابط النهائي", uses_https: "يستخدم HTTPS", cookies_checked: "الكوكيز المفحوصة",
  domain: "النطاق", spf: "SPF", dmarc: "DMARC", caa: "CAA", dnssec_present: "DNSSEC موجود",
  mx: "سجلات MX", records: "السجلات", generated_at: "وقت إنشاء التقرير", tool_version: "إصدار الأداة",
  open_port_count: "عدد المنافذ المفتوحة", exposure_score: "درجة التعرّض (الأعلى أفضل)", sections: "أقسام التقرير",
  lookup: "البحث", ping: "Ping", ports: "المنافذ", tls: "TLS", http_headers: "ترويسات HTTP",
  dns_security: "أمان DNS"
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
  buttons.forEach((button) => { button.disabled = isLoading; });
}

function showStatus(message, type = "") {
  statusElement.textContent = message;
  statusElement.className = `status ${type}`.trim();
}

function value(selector) {
  return document.querySelector(selector).value.trim();
}

function required(selector, message) {
  const result = value(selector);
  if (!result) throw new Error(message);
  return result;
}

function buildUrl(action) {
  const params = new URLSearchParams();
  const targetActions = {
    whois: "#whois-target",
    lookup: "#lookup-target",
    reverse: "#reverse-target",
    country: "#country-target",
    subnet: "#network-cidr",
    mask: "#mask-value",
    convert: "#unit-value",
    tls: "#tls-target",
    headers: "#headers-target",
    "dns-security": "#dnssec-target",
    mac: "#mac-target",
    wol: "#wol-target",
    report: "#report-target",
    merge: "#merge-value",
  };

  if (targetActions[action]) {
    params.set("target", required(targetActions[action], "أدخل القيمة المطلوبة أولًا."));
  } else if (action === "ping") {
    params.set("host", required("#ping-host", "أدخل الجهاز أو عنوان IP أولًا."));
  } else if (action === "traceroute") {
    params.set("host", required("#traceroute-host", "أدخل الجهاز أو عنوان IP أولًا."));
  } else if (action === "discover") {
    params.set("network", required("#discover-network", "أدخل نطاق الشبكة أولًا."));
  } else if (action === "ports") {
    params.set("host", required("#ports-host", "أدخل الجهاز أو عنوان IP أولًا."));
    const ports = value("#ports-list");
    if (ports) params.set("ports", ports);
    params.set("banner", "1");
  } else if (action === "split") {
    params.set("target", required("#split-cidr", "أدخل الشبكة بصيغة CIDR أولًا."));
    const splitValue = value("#split-value") || "4";
    if (splitValue.startsWith("/")) params.set("prefix", splitValue.slice(1));
    else params.set("count", splitValue);
  } else if (action === "proxy") {
    params.set("proxy", required("#proxy-url", "أدخل رابط البروكسي أولًا."));
  }

  const query = params.toString();
  return `/api/${action}${query ? `?${query}` : ""}`;
}

async function run(action) {
  setLoading(true);
  clearResult();
  showStatus(["discover", "traceroute"].includes(action) ? "جارٍ التنفيذ، قد يستغرق ذلك بعض الوقت…" : "جارٍ التنفيذ…");
  try {
    const response = await fetch(buildUrl(action));
    const payload = await response.json();
    if (!response.ok || !payload.ok) throw new Error(payload.error || "حدث خطأ غير متوقع.");
    showResult(payload.result);
    showStatus("اكتملت العملية بنجاح.", "success");
  } catch (error) {
    showStatus(error.message || "حدث خطأ غير متوقع.", "error");
  } finally {
    setLoading(false);
  }
}

buttons.forEach((button) => button.addEventListener("click", () => run(button.dataset.action)));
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
  } else if (input.id === "mac-target" || input.id === "wol-target") {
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
