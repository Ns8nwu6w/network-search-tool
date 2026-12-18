const statusElement = document.querySelector("#status");
const outputElement = document.querySelector("#output");
const buttons = [...document.querySelectorAll("button[data-action]")];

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
  } else if (action === "proxy") {
    params.set("proxy", required("#proxy-url", "أدخل رابط البروكسي أولًا."));
  }

  const query = params.toString();
  return `/api/${action}${query ? `?${query}` : ""}`;
}

async function run(action) {
  setLoading(true);
  outputElement.textContent = "";
  showStatus(["discover", "traceroute"].includes(action) ? "جارٍ التنفيذ، قد يستغرق ذلك بعض الوقت…" : "جارٍ التنفيذ…");
  try {
    const response = await fetch(buildUrl(action));
    const payload = await response.json();
    if (!response.ok || !payload.ok) throw new Error(payload.error || "حدث خطأ غير متوقع.");
    outputElement.textContent = JSON.stringify(payload.result, null, 2);
    showStatus("اكتملت العملية بنجاح.", "success");
  } catch (error) {
    showStatus(error.message || "حدث خطأ غير متوقع.", "error");
  } finally {
    setLoading(false);
  }
}

buttons.forEach((button) => button.addEventListener("click", () => run(button.dataset.action)));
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
