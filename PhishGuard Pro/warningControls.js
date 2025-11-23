// warningControls.js
(() => {
  console.log("⚠️ Warning controller loaded");

  // Read the target URL from <body data-url="">
  const targetUrl = document.body.getAttribute("data-url");

  const goBackBtn = document.getElementById("goBackBtn");
  const proceedBtn = document.getElementById("proceedBtn");

  // Go Back button
  goBackBtn.addEventListener("click", () => {
    if (history.length > 1) {
      history.back();
    } else {
      location.href = "about:blank";
    }
  });

  // Proceed Anyway button
  proceedBtn.addEventListener("click", () => {
    chrome.runtime.sendMessage(
      { type: "PROCEED_TO_SITE", url: targetUrl },
      (res) => {
        if (res && res.success) {
          location.href = targetUrl;
        } else {
          alert("Failed to proceed to website.");
        }
      }
    );
  });
})();
