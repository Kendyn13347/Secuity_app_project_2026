"use strict";
// The token arrives in the URL fragment (#token=...), which is never sent to
// the server or leaked via Referer. Read it, then scrub it from the address bar.
const token = new URLSearchParams(location.hash.slice(1)).get("token");
history.replaceState(null, "", location.pathname);

const flash = (msg, isError) => {
  const el = document.getElementById("flash");
  el.textContent = msg;
  el.className = isError ? "error" : "ok";
};

if (!token) flash("This reset link is missing its token. Request a new one.", true);

document.getElementById("reset-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const new_password = new FormData(e.target).get("new_password");
  const res = await fetch("/api/auth/password-reset/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, new_password }),
  });
  const data = await res.json().catch(() => ({}));
  if (res.ok) {
    e.target.hidden = true;
    flash(data.status);
  } else {
    flash((data.error && data.error.message) || "Reset failed.", true);
  }
});
