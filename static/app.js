// Show non-2xx HTMX responses (403, 500, ...) in the error banner instead of
// silently ignoring them. Server error bodies are plain text.
(function () {
  function banner() { return document.getElementById("error-flash"); }
  document.addEventListener("htmx:responseError", function (e) {
    var b = banner();
    if (!b) return;
    b.textContent = e.detail.xhr.responseText || ("Request failed (" + e.detail.xhr.status + ")");
    b.hidden = false;
  });
  document.addEventListener("htmx:sendError", function () {
    var b = banner();
    if (!b) return;
    b.textContent = "Cannot reach the server.";
    b.hidden = false;
  });
  document.addEventListener("htmx:beforeRequest", function () {
    var b = banner();
    if (b) b.hidden = true;
  });
})();
