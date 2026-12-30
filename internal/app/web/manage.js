"use strict";

const $ = (id) => document.getElementById(id);
let session = null; // { csrf, username, destinations: [label], server, on, since, sent }

async function api(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (session) headers["X-CSRF-Token"] = session.csrf;
  const res = await fetch(path, { method, headers, body: body && JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error || `server error ${res.status}`), { status: res.status });
  return data;
}

function show(info, message = "") {
  session = info;
  $("signed-out").hidden = Boolean(info);
  $("signed-in").hidden = !info;
  $("error").textContent = "";
  if (!info) return;
  const { on, destinations, server } = info;
  const link = Object.assign(document.createElement("a"), { href: server, textContent: server.replace("https://", ""), rel: "noreferrer" });
  const places = new Intl.ListFormat("en").format(destinations);
  if (on) {
    const since = new Date(info.since).toLocaleDateString("en-GB", { dateStyle: "long" });
    $("state").replaceChildren("You can send files to your ", places, " from any computer: open ", link,
      ` and log in as ${info.username}. Turned on since ${since}.`);
  } else {
    $("state").replaceChildren("Send files to your ", places, " from any computer, at ", link, ". It is off. To turn it on, choose a password for it.");
  }
  const late = info.sent || !on && !message ? "" : "The drop page can't be reached right now. It gets this change as soon as it can, usually within a minute.";
  $("note").textContent = [message, late].filter(Boolean).join(" ");
  $("who").textContent = `Signed in as ${info.username}`;
  $("username").value = info.username;
  form(!on);
}

function form(open) {
  $("set").reset();
  $("username").value = session.username;
  $("set").hidden = !open;
  $("actions").hidden = open;
  $("cancel").hidden = !session.on;
  $("save").textContent = session.on ? "Save password" : "Turn on";
}

async function run(button, work) {
  $("error").textContent = "";
  button.disabled = true;
  try {
    await work();
  } catch (err) {
    if (err.status === 401) show(null);
    $("error").textContent = err instanceof TypeError ? "No connection to the server." : err.message;
  } finally {
    button.disabled = false;
  }
}

$("set").addEventListener("submit", (e) => {
  e.preventDefault();
  if ($("new").value !== $("repeat").value) {
    $("error").textContent = "The two passwords are different.";
    $("repeat").select();
    return;
  }
  const message = session.on ? "Your new password is saved. You are logged out everywhere on the drop page." : "It is on.";
  run($("save"), async () => show(await api("POST", "/api/on", { password: $("new").value }), message));
});
$("change").addEventListener("click", () => {
  $("note").textContent = "";
  form(true);
  $("new").focus();
});
$("cancel").addEventListener("click", () => show(session));
$("off").addEventListener("click", () => {
  if (!confirm("Turn it off? You can turn it on again here at any time, with a new password.")) return;
  run($("off"), async () => show(await api("POST", "/api/off"), "It is off now. Files you already sent still arrive."));
});
$("logout").addEventListener("click", () => run($("logout"), async () => {
  await api("POST", "/api/logout");
  show(null);
}));

const problem = {
  again: "Signing in didn't work. Please try again.",
  refused: "Your account can't use this. Ask the person who runs it to add it.",
  provider: "The login service can't be reached. Please try again later.",
}[new URLSearchParams(location.search).get("error")];
history.replaceState(null, "", "/");
api("GET", "/api/info").then((info) => {
  $("title").textContent = document.title = info.title;
  show(info.session);
  if (problem) $("error").textContent = problem;
}, () => { $("error").textContent = "No connection to the server."; });
