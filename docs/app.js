const statusElement = document.querySelector("#status");
const outputElement = document.querySelector("#output");
const buttons = [...document.querySelectorAll("button[data-action]")];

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

async function run(action) {
  setLoading(true);
  outputElement.textContent = "";
  showStatus("جارٍ التنفيذ…");

  try {
    let result;
    if (action === "info") result = await connectionInfo();
    else if (action === "lookup") result = await lookup(value("#lookup-target"));
    else if (action === "website") result = await checkWebsite(value("#website-target"));
    else if (action === "local") {
      result = {
        local_version: "python3 gui.py",
        local_url: "http://127.0.0.1:8000",
        features: [
          "اكتشاف أجهزة الشبكة المحلية",
          "فحص منافذ TCP",
          "بحث IP وDNS",
          "معلومات الجهاز المحلي",
        ],
      };
    }

    outputElement.textContent = JSON.stringify(result, null, 2);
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
  outputElement.textContent = "";
  showStatus("اختر عملية للبدء.");
});

document.querySelectorAll("input").forEach((input) => {
  input.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    const button = input.closest(".card")?.querySelector("button[data-action]");
    if (button) run(button.dataset.action);
  });
});
