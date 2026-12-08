// Live view: follows the audit chain over Server-Sent Events and refreshes the
// queue and the case's actions in place. No inline script anywhere (CSP).
(function () {
  "use strict";
  var feed = document.getElementById("feed");
  if (!feed || typeof EventSource === "undefined") { return; }
  var pending = null;

  function refresh(el) {
    var url = el.getAttribute("data-fragment");
    if (!url) { return; }
    fetch(url, {credentials: "same-origin"}).then(function (r) {
      if (r.ok) { return r.text(); }
      return null;
    }).then(function (html) {
      // the fragment is rendered server-side with every value escaped
      if (html !== null) { el.innerHTML = html; }
    });
  }

  function refreshSoon() {
    if (pending) { clearTimeout(pending); }
    pending = setTimeout(function () {
      var q = document.getElementById("queue");
      var a = document.getElementById("actions");
      if (q) { refresh(q); }
      if (a) { refresh(a); }
    }, 300);
  }

  var src = new EventSource("/api/events");
  src.onmessage = function (msg) {
    var ev;
    try { ev = JSON.parse(msg.data); } catch (err) { return; }
    var li = document.createElement("li");
    li.className = "new";
    li.textContent = ev.ts.slice(11, 19) + " " + ev.actor + ": " + ev.event + (ev.case_id ? " " + ev.case_id : "");
    feed.insertBefore(li, feed.firstChild);
    while (feed.childNodes.length > 60) { feed.removeChild(feed.lastChild); }
    var caseId = document.body.getAttribute("data-case");
    if (!caseId || ev.case_id === caseId || document.getElementById("queue")) { refreshSoon(); }
  };
})();
