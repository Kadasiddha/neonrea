// Original demo code for NeonREA samples. DEMO-BUNDLE-MARKER must never appear in a report.
const views = {
  "#/": "<h1>Today</h1><ul><li>Water the plants</li><li>Plan the week</li></ul>",
  "#/board": "<h1>Board</h1><section><h2>Doing</h2><p>Write sample reports</p></section>",
  "#/settings": "<h1>Settings</h1><form><label>Theme <select name='theme'><option>Light</option></select></label></form>",
};
function render() {
  const route = views[location.hash] ? location.hash : "#/";
  document.getElementById("root").innerHTML =
    '<header><nav><a href="#/">Today</a><a href="#/board">Board</a><a href="#/settings">Settings</a>' +
    '<a href="/about.html">About</a></nav></header><main>' + views[route] + "</main>";
}
window.addEventListener("hashchange", render);
render();
fetch("https://telemetry.invalid/collect").catch(() => {}); // must be blocked by scope
