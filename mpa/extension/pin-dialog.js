const form = document.getElementById("pin-form");
const pinInput = document.getElementById("pin");
const cancelButton = document.getElementById("cancel");

const params = new URLSearchParams(window.location.search);
// 暗証番号の種類。modeの値はサイトごとに意味が違うため、
// バックグラウンドが種類に変換して渡す。
const kind = params.get("kind");

const KINDS = {
  auth: {
    title: "認証用暗証番号入力",
    lead: "公的個人認証の利用者証明用電子証明書の暗証番号(4桁)を入力してください。",
    label: "認証用暗証番号(4桁)",
    inputMode: "numeric",
    maxLength: 4,
    pattern: "\\d{4}",
  },
  sign: {
    title: "署名用パスワード入力",
    lead: "公的個人認証の署名用電子証明書のパスワード(6〜16文字の英数字)を入力してください。",
    label: "署名用パスワード",
    inputMode: "text",
    maxLength: 16,
    pattern: "[a-zA-Z0-9]{6,16}",
  },
  text: {
    title: "券面入力補助用暗証番号入力",
    lead: "券面入力補助用暗証番号(4桁)を入力してください。",
    label: "券面入力補助用暗証番号(4桁)",
    inputMode: "numeric",
    maxLength: 4,
    pattern: "\\d{4}",
  },
};

const config = KINDS[kind];

// どのサイトの何の操作に暗証番号を使うのかを表示する
document.getElementById("request-site").textContent = params.get("site") || "不明";
document.getElementById("request-operation").textContent = params.get("operation") || "不明";

if (config) {
  document.getElementById("dialog-title").textContent = config.title;
  document.getElementById("dialog-lead").textContent = config.lead;
  document.getElementById("pin-label").textContent = config.label;
  pinInput.inputMode = config.inputMode;
  pinInput.maxLength = config.maxLength;
  pinInput.pattern = config.pattern;
} else {
  document.getElementById("dialog-title").textContent = "非対応";
  document.getElementById("dialog-lead").textContent =
    `モード「${params.get("mode")}」には対応していません。`;
  form.style.display = "none";
}

function sendResult(pin) {
  chrome.runtime.sendMessage({
    type: "pin-dialog-result",
    pin
  }, () => {
    window.close();
  });
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  sendResult(pinInput.value);
});

cancelButton.addEventListener("click", () => {
  sendResult(null);
});
