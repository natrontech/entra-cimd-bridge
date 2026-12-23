// Allow, which starts disabled, stays off until the page has had focus for a second
// Otherwise the second click of a double click meant for a window above this page could approve a client nobody looked at
const allow = document.querySelector(".primary");
let timer;
function arm() {
  allow.disabled = true;
  clearTimeout(timer);
  if (document.hasFocus()) timer = setTimeout(() => { allow.disabled = false; }, 1000);
}
addEventListener("focus", arm);
addEventListener("blur", arm);
arm();
