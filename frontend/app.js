// Minimal front end for the Team 2 slice. No framework; all text is set with
// textContent (never innerHTML) so user data can't inject HTML/JS.
"use strict";

let csrfToken = null;
let config = { fake_payments: true, stripe_publishable_key: "" };
let stripe = null;
let cardElement = null;
let bookingKey = null; // one Idempotency-Key per payment attempt
let adminTarget = null;

const $ = (sel) => document.querySelector(sel);

async function api(path, { method = "GET", body, headers = {} } = {}) {
  const opts = { method, credentials: "same-origin", headers: { ...headers } };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  if (method !== "GET" && csrfToken) opts.headers["X-CSRF-Token"] = csrfToken;
  const res = await fetch("/api" + path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = data.error || {};
    // Show the correlation ID so support/other teams can find this error in the logs.
    const ref = e.correlation_id ? ` (ref: ${e.correlation_id.slice(0, 8)})` : "";
    const err = new Error((e.message || "Request failed") + ref);
    err.status = res.status;
    err.code = data.error && data.error.code;
    throw err;
  }
  return data;
}

function flash(msg, isError = false) {
  const el = $("#flash");
  el.textContent = msg;
  el.className = isError ? "error" : "ok";
}

function formData(form) {
  return Object.fromEntries(new FormData(form).entries());
}

function onSubmit(selector, handler) {
  $(selector).addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = e.target.querySelector("button[type=submit]");
    if (btn) btn.disabled = true;
    try { await handler(e.target); } catch (err) { flash(err.message, true); }
    finally { if (btn) btn.disabled = false; }
  });
}

// ---------------- auth ----------------

async function loadMe() {
  try {
    const data = await api("/auth/me");
    csrfToken = data.csrf_token;
    await showSignedIn(data.user);
  } catch {
    showSignedOut();
  }
}

function showSignedOut() {
  csrfToken = null;
  $("#signed-out").hidden = false;
  $("#signed-in").hidden = true;
  $("#login-card").hidden = false;
  $("#register-card").hidden = true;
}

async function showSignedIn(user) {
  $("#signed-out").hidden = true;
  $("#signed-in").hidden = false;
  $("#me-email").textContent = user.email;
  $("#me-role").textContent = user.role;
  $("#admin-panel").hidden = user.role !== "admin"; // convenience only; server enforces the role
  await Promise.all([loadStudentId(), loadCards(), loadRides()]);
  setupCardInput();
}

onSubmit("#login-form", async (form) => {
  const data = await api("/auth/login", { method: "POST", body: formData(form) });
  csrfToken = data.csrf_token;
  form.reset();
  flash("Signed in.");
  await showSignedIn(data.user);
});

function showAuthView(view) {
  $("#login-card").hidden = view !== "login";
  $("#register-card").hidden = view !== "register";
  const first = view === "login" ? "#login-form input" : "#register-form input";
  $(first).focus();
}

$("#show-register").addEventListener("click", () => { flash(""); showAuthView("register"); });
$("#show-login").addEventListener("click", () => { flash(""); showAuthView("login"); });

onSubmit("#register-form", async (form) => {
  const { email } = formData(form);
  // Only school emails can sign up. (The server checks this too.)
  if (!email.trim().toLowerCase().endsWith(".edu")) {
    flash("Please enter a correct school email", true);
    return;
  }
  await api("/auth/register", { method: "POST", body: formData(form) });
  form.reset();
  showAuthView("login");
  $("#login-form [name=email]").value = email;
  $("#login-form [name=password]").focus();
  flash("Account created. Sign in to continue.");
});

onSubmit("#forgot-form", async (form) => {
  const data = await api("/auth/password-reset/request", { method: "POST", body: formData(form) });
  flash(data.status);
});

$("#logout").addEventListener("click", async () => {
  await api("/auth/logout", { method: "POST" }).catch(() => {});
  flash("Signed out.");
  showSignedOut();
});

$("#logout-all").addEventListener("click", async () => {
  await api("/auth/logout-all", { method: "POST" }).catch(() => {});
  flash("Signed out on every device.");
  showSignedOut();
});

// ---------------- student ID ----------------

async function loadStudentId() {
  const s = await api("/student-id");
  if (!s.linked) {
    $("#sid-status").textContent = "No student ID linked yet. You need one to book rides.";
  } else if (s.status === "verified") {
    $("#sid-status").textContent = `Verified: ${s.student_id} (since ${new Date(s.verified_at).toLocaleDateString()})`;
  } else {
    $("#sid-status").textContent = `Linked: ${s.student_id}, but not currently eligible for transportation. Contact student services.`;
  }
  $("#sid-form").hidden = s.linked;
}

onSubmit("#sid-form", async (form) => {
  await api("/student-id/link", { method: "POST", body: formData(form) });
  form.reset();
  flash("Student ID verified and linked.");
  await loadStudentId();
});

// ---------------- payment methods ----------------

function setupCardInput() {
  const useStripe = !config.fake_payments && config.stripe_publishable_key && window.Stripe;
  $("#stripe-area").hidden = !useStripe;
  $("#fake-area").hidden = !!useStripe;
  if (useStripe && !stripe) {
    stripe = window.Stripe(config.stripe_publishable_key);
    cardElement = stripe.elements().create("card");
    cardElement.mount("#card-element");
  }
}

async function loadCards() {
  const { payment_methods } = await api("/payment-methods");
  const list = $("#cards");
  const pay = $("#pay-select");
  list.replaceChildren();
  pay.replaceChildren();
  if (payment_methods.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No cards saved.";
    list.append(li);
  }
  for (const c of payment_methods) {
    const li = document.createElement("li");
    const label = `${c.brand.toUpperCase()} •••• ${c.last4}  exp ${String(c.exp_month).padStart(2, "0")}/${c.exp_year}`;
    li.append(document.createTextNode(label + (c.is_default ? "  (default)" : "") +
      (c.status !== "active" ? `  [${c.status}]` : "") + "  "));
    if (!c.is_default && c.status === "active") {
      const b = document.createElement("button");
      b.textContent = "Make default";
      b.className = "small secondary";
      b.onclick = () => api(`/payment-methods/${c.id}`, { method: "PUT", body: { is_default: true } })
        .then(loadCards).catch((e) => flash(e.message, true));
      li.append(b);
    }
    const del = document.createElement("button");
    del.textContent = "Remove";
    del.className = "small danger";
    del.onclick = () => api(`/payment-methods/${c.id}`, { method: "DELETE" })
      .then(() => { flash("Card removed."); return loadCards(); }).catch((e) => flash(e.message, true));
    li.append(del);
    list.append(li);

    if (c.status === "active") {
      const opt = document.createElement("option");
      opt.value = c.id;
      opt.textContent = label;
      opt.selected = c.is_default;
      pay.append(opt);
    }
  }
}

onSubmit("#card-form", async (form) => {
  let pmId;
  if (stripe && !$("#stripe-area").hidden) {
    // Card number goes browser -> Stripe. We only get back a pm_... token.
    const { paymentMethod, error } = await stripe.createPaymentMethod({ type: "card", card: cardElement });
    if (error) throw new Error(error.message);
    pmId = paymentMethod.id;
  } else {
    // Fake mode: unique suffix so the same test card can be added more than once.
    pmId = `${formData(form).fake_pm}_${crypto.randomUUID().replaceAll("-", "").slice(0, 12)}`;
  }
  await api("/payment-methods", { method: "POST", body: { payment_method_id: pmId } });
  if (cardElement) cardElement.clear();
  flash("Card added.");
  await loadCards();
});

// ---------------- booking (stub) ----------------

async function loadRides() {
  const { rides } = await api("/rides/options");
  const sel = $("#ride-select");
  sel.replaceChildren(...rides.map((r) => {
    const o = document.createElement("option");
    o.value = r.id;
    o.textContent = `${r.name} - $${(r.price_cents / 100).toFixed(2)}`;
    return o;
  }));
}

// A new key whenever the user changes what they're paying for. Double clicks
// and retries of the same attempt reuse it, so they can't double-charge.
$("#book-form").addEventListener("change", () => { bookingKey = null; });

onSubmit("#book-form", async (form) => {
  const f = formData(form);
  if (!f.payment_method_id) throw new Error("Add a card first.");
  bookingKey = bookingKey || crypto.randomUUID();
  const data = await api("/rides/book", {
    method: "POST",
    headers: { "Idempotency-Key": bookingKey },
    body: { ride_id: f.ride_id, payment_method_id: Number(f.payment_method_id) },
  });
  bookingKey = null;
  $("#book-result").textContent =
    `Booking ${data.booking.id} confirmed: ${data.booking.ride_name}, charged $${(data.charge.amount_cents / 100).toFixed(2)} ` +
    `to ${data.charge.card.brand} •••• ${data.charge.card.last4}.`;
  flash("Ride booked.");
});

// ---------------- admin ----------------

onSubmit("#admin-find", async (form) => {
  adminTarget = await api("/admin/users/search", { method: "POST", body: { email: formData(form).email } });
  $("#admin-user").hidden = false;
  $("#admin-summary").textContent = JSON.stringify(adminTarget, null, 2);
  $("#admin-audit").textContent = "";
});

document.querySelectorAll("#admin-user [data-action]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    if (!adminTarget) return;
    const action = btn.dataset.action;
    try {
      if (action === "audit") {
        const { events } = await api(`/admin/audit?user_id=${adminTarget.id}&limit=50`);
        $("#admin-audit").textContent = events
          .map((e) => `${e.at}  ${e.type}  ${e.success ? "ok" : "FAIL"}  ${JSON.stringify(e.details)}`)
          .join("\n");
        return;
      }
      const res = await api(`/admin/users/${adminTarget.id}/${action}`, {
        method: "POST", body: { reason: $("#admin-reason").value },
      });
      if (res.id) { adminTarget = res; $("#admin-summary").textContent = JSON.stringify(res, null, 2); }
      flash(`Done: ${action}`);
    } catch (e) { flash(e.message, true); }
  });
});

// ---------------- start ----------------

(async () => {
  config = await api("/config").catch(() => config);
  await loadMe();
})();
