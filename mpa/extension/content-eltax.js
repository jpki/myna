// eLTAX PCdesk(WEB版)用のcontent script
//
// ページは "launchElpki" イベントで署名を要求し、"recvElpkiMsg" イベントで結果を受け取る。
// マイナポータル用のcontent.jsとはイベント名も隠し項目も別で、このスクリプトは
// eLTAXのホストでのみ動く。

// ページが要求する署名用プラグインのバージョン。
// サーバーが返す必要バージョン(2026年12月時点で"7")以上である必要がある。
const ELPKI_EXTENSION_VERSION = "9";
const ELPKI_APP_VERSION = "7";

// 応答がない場合に公式の拡張機能が返すエラーコード
const ELPKI_NO_RESPONSE_ERRCODE = "EW044-C300";

function addHiddenInput(id, value) {
  const input = document.createElement("input");
  input.id = id;
  input.type = "hidden";
  input.value = value;
  document.body.appendChild(input);
}

// ページはHTTPのUser-Agentでブラウザーを判定し、参照する隠し項目を変える。
// Chrome系は "-chrome-" 付き、それ以外(Firefox)は付かないIDを見るため、両方を用意する。
// "installed-elpki-edge-extension-version" は旧プラグインの印で、存在すると
// 未セットアップと判定されるため追加しない。
addHiddenInput("installed-elpki-chrome-extension-version", ELPKI_EXTENSION_VERSION);
addHiddenInput("installed-elpki-chrome-app-version", ELPKI_APP_VERSION);
addHiddenInput("installed-elpki-extension-version", ELPKI_EXTENSION_VERSION);
addHiddenInput("installed-elpki-app-version", ELPKI_APP_VERSION);

function dispatchResponse(response) {
  document.dispatchEvent(
    new CustomEvent("recvElpkiMsg", { bubbles: true, detail: JSON.stringify(response) })
  );
}

document.addEventListener("launchElpki", (event) => {
  let request;
  try {
    request = JSON.parse(event.detail);
  } catch (error) {
    console.error("[MPA:ELTAX] launchElpki: 要求を解釈できません:", error);
    dispatchResponse({ result: "1", errcode: ELPKI_NO_RESPONSE_ERRCODE });
    return;
  }

  chrome.runtime.sendMessage({ type: "launch-eltax", message: request }, (response) => {
    if (response == null) {
      console.error(
        "[MPA:ELTAX] launchElpki failed:",
        chrome.runtime.lastError ? chrome.runtime.lastError.message : "no response",
        "(詳細は拡張機能のバックグラウンドのコンソールを確認してください)"
      );
      response = { mode: request.mode, result: "1", errcode: ELPKI_NO_RESPONSE_ERRCODE };
    }
    dispatchResponse(response);
  });
});

// 暗証番号の入力中にページを離れたら、入力ダイアログを閉じて署名しない
window.addEventListener("pagehide", () => {
  chrome.runtime.sendMessage({ type: "page-unload" }, () => {
    void chrome.runtime.lastError;
  });
});
