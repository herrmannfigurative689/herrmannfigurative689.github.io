(function () {
  var s = document.currentScript, idx = [], q = document.getElementById("q"),
      out = document.getElementById("results"), count = document.getElementById("count");
  var boxes = Array.prototype.slice.call(document.querySelectorAll(".filters input"));
  function bucket(e) {
    if (e.k === "kev") return "kev";
    if (e.k === "cve" || e.k === "advisory") return (e.s === "CRITICAL" || e.s === "HIGH") ? e.s : "other";
    return "news";
  }
  function render() {
    var on = {}, terms = q.value.toLowerCase().split(/\s+/).filter(Boolean), hits = [];
    boxes.forEach(function (b) { on[b.value] = b.checked; });
    for (var i = 0; i < idx.length && hits.length < 300; i++) {
      var e = idx[i], hay = (e.t + " " + e.c.join(" ") + " " + e.src).toLowerCase();
      if (!on[bucket(e)]) continue;
      if (terms.every(function (t) { return hay.indexOf(t) !== -1; })) hits.push(e);
    }
    count.textContent = hits.length + (hits.length === 300 ? "+" : "") + " results";
    out.textContent = "";
    hits.forEach(function (e) {
      var li = document.createElement("li"), d = document.createElement("span"),
          a = document.createElement("a"), m = document.createElement("span");
      li.className = "row"; d.className = m.className = "meta";
      d.textContent = e.d + " ";
      a.textContent = e.t;
      if (/^(https?:\/\/|\/)/i.test(e.u)) a.href = e.u;
      m.textContent = " " + e.src + (e.s ? " · " + e.s : "");
      li.appendChild(d); li.appendChild(a); li.appendChild(m); out.appendChild(li);
    });
  }
  fetch(s.getAttribute("data-index")).then(function (r) { return r.json(); }).then(function (d) {
    idx = d; var p = new URLSearchParams(location.search).get("q"); if (p) q.value = p; render();
  });
  q.addEventListener("input", render);
  boxes.forEach(function (b) { b.addEventListener("change", render); });
})();
