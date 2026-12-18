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

function buildUrl(action) {
  const params = new URLSearchParams();

  if (action === "lookup") {
    const target = value("#lookup-target");
    if (!target) throw new Error("أدخل اسم نطاق أو عنوان IP أولًا.");
    params.set("target", target);
  }

  if (action === "discover") {
    const network = value("#discover-network");
    if (!network) throw new Error("أدخل نطاق الشبكة، مثل 192.168.1.0/24.");
    params.set("network", network);
  }

  if (action === "ports") {
    const host = value("#ports-host");
    if (!host) throw new Error("أدخل الجهاز أو عنوان IP أولًا.");
    params.set("host", host);
    const ports = value("#ports-list");
    if (ports) params.set("ports", ports);
  }

  const query = params.toString();
  return `/api/${action}${query ? `?${query}` : ""}`;
}

async function run(action) {
  setLoading(true);
  outputElement.textContent = "";
  showStatus(action === "discover" ? "جارٍ اكتشاف الأجهزة، قد يستغرق ذلك بعض الوقت…" : "جارٍ التنفيذ…");

  try {
    const response = await fetch(buildUrl(action));
    const payload = await response.json();
    if (!response.ok || !payload.ok) {
      throw new Error(payload.error || "حدث خطأ غير متوقع.");
    }
    outputElement.textContent = JSON.stringify(payload.result, null, 2);
    showStatus("اكتملت العملية بنجاح.", "success");
  } catch (error) {
    const message = error instanceof TypeError
      ? "تعذر الاتصال بالخادم المحلي. شغّل الأداة أولًا بالأمر: python3 gui.py"
      : error.message;
    showStatus(message, "error");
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
    const card = input.closest(".card");
    const button = card?.querySelector("button[data-action]");
    if (button) run(button.dataset.action);
  });
});
