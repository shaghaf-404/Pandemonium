// Blue console. No inline script anywhere (the CSP allows scripts from /static only).
// 1. Bars: the CSP also forbids inline style attributes, so widths come from data-w.
// 2. Pages with data-refresh reload themselves (system health).
// 3. Live activity: follows the audit chain over Server-Sent Events and refreshes
//    the queue and the open case in place.
// 4. The AI advice card updates itself while the AI works.
// 5. Dashboards and lists refresh their content in place.
(function () {
  "use strict";

  function sizeBars(root) {
    var scope = root || document;
    // bars, gauges and two-sided SHAP bars: the first child takes the width
    var bars = scope.querySelectorAll(".bar[data-w], .gauge[data-w], .dbar[data-w]");
    for (var i = 0; i < bars.length; i++) {
      var inner = bars[i].firstElementChild;
      if (inner) { inner.style.width = bars[i].getAttribute("data-w") + "%"; }
      var t = bars[i].getAttribute("data-t");
      var mark = bars[i].querySelector("b");
      if (t !== null && mark) { mark.style.left = t + "%"; }
    }
    // stacked shares: each segment carries its own width
    var segs = scope.querySelectorAll(".stack > i[data-w]");
    for (var j = 0; j < segs.length; j++) { segs[j].style.width = segs[j].getAttribute("data-w") + "%"; }
  }
  sizeBars(document);

  var auto = document.querySelector("[data-refresh]");
  if (auto) {
    var sec = parseInt(auto.getAttribute("data-refresh"), 10) || 15;
    setTimeout(function () { window.location.reload(); }, sec * 1000);
  }

  var pending = null;

  function refresh(el) {
    var url = el.getAttribute("data-fragment");
    if (!url) { return; }
    fetch(url, {credentials: "same-origin"}).then(function (r) {
      return r.ok ? r.text() : null;
    }).then(function (html) {
      // the fragment is rendered server-side with every value escaped
      if (html !== null) { el.innerHTML = html; sizeBars(el); }
    });
  }

  // 4. AI advice: while the local AI is working, look again every few seconds
  //    so the advice shows up without a reload (also covers a missed live event).
  var tri = document.getElementById("triage");
  if (tri) {
    setInterval(function () {
      if (tri.querySelector("[data-running]")) { refresh(tri); }
    }, 4000);
  }

  // 5. Dashboards and lists (cases, queue, incidents, reports, ...) refresh their
  //    content in place: on live activity and every 15 s, never while you type,
  //    select text or have a form open, and keeping the scroll position and open sections.
  var LIVE_PAGES = ["/", "/cases", "/queue", "/incidents", "/telemetry", "/reports", "/soar-results",
                    "/audit", "/vault", "/deception", "/redcheck", "/outcomes"];
  var main = document.querySelector("main");
  var livePage = main && LIVE_PAGES.indexOf(window.location.pathname) >= 0 && !document.querySelector("[data-refresh]");
  var softPending = null;

  function busy() {
    var a = document.activeElement;
    if (a && main.contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) { return true; }
    var sel = window.getSelection && window.getSelection();
    return !!(sel && String(sel).length);
  }

  function softRefresh() {
    if (!livePage || document.hidden || busy()) { return; }
    fetch(window.location.href, {credentials: "same-origin"}).then(function (r) {
      return r.ok && !r.redirected ? r.text() : null;
    }).then(function (html) {
      if (html === null || busy()) { return; }
      var fresh = new DOMParser().parseFromString(html, "text/html").querySelector("main");
      if (!fresh) { return; }
      var open = [];
      var ds = main.querySelectorAll("details");
      for (var i = 0; i < ds.length; i++) { open.push(ds[i].open); }
      var y = window.scrollY;
      // the page is rendered server-side with every value escaped
      main.innerHTML = fresh.innerHTML;
      var nd = main.querySelectorAll("details");
      for (var j = 0; j < nd.length && j < open.length; j++) { nd[j].open = open[j]; }
      sizeBars(main);
      window.scrollTo(0, y);
    });
  }

  function softSoon() {
    if (!livePage) { return; }
    if (softPending) { clearTimeout(softPending); }
    softPending = setTimeout(softRefresh, 1000);
  }
  if (livePage) { setInterval(softRefresh, 15000); }

  var feed = document.getElementById("feed");
  if (!feed || typeof EventSource === "undefined") { return; }

  function refreshSoon() {
    if (pending) { clearTimeout(pending); }
    pending = setTimeout(function () {
      var q = document.getElementById("queue");
      var a = document.getElementById("actions");
      if (q) { refresh(q); }
      if (a) { refresh(a); }
      if (tri) { refresh(tri); }
    }, 300);
  }

  var src = new EventSource("/api/events");
  src.onmessage = function (msg) {
    var ev;
    try { ev = JSON.parse(msg.data); } catch (err) { return; }
    var li = document.createElement("li");
    li.className = "new";
    li.textContent = ev.ts.slice(11, 19) + "  " + ev.actor + "  " + ev.event + (ev.case_id ? "  " + ev.case_id : "");
    feed.insertBefore(li, feed.firstChild);
    setTimeout(function () { li.className = ""; }, 2500);
    while (feed.childNodes.length > 60) { feed.removeChild(feed.lastChild); }
    var caseId = document.body.getAttribute("data-case");
    if (!caseId || ev.case_id === caseId || document.getElementById("queue")) { refreshSoon(); }
    softSoon();
  };
})();
