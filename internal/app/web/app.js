"use strict";

const $ = (id) => document.getElementById(id);
const PARALLEL = 3; // pieces of one file at the same time
const TRIES = 8; // per piece, with growing pauses: about two minutes in total
const STALL = 60_000;

let accounts = false; // everyone has their own username and password
let session = null; // { csrf, username, destinations: [{ id, label, publicKey? }], chunkSize, maxFileSize }
const queue = [];
let running = false;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

async function api(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (session) headers["X-CSRF-Token"] = session.csrf;
  const res = await fetch(path, { method, headers, body: body && JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new HttpError(res.status, data.error || `server error ${res.status}`);
  return data;
}

// Repeats what may work next time: network trouble, server errors, busy.
async function retry(work) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await work();
    } catch (err) {
      const status = err.status ?? 0;
      const temporary = err instanceof HttpError && (status === 0 || status >= 500 && status !== 507 || [408, 409, 422, 429].includes(status));
      if (!temporary && !(err instanceof TypeError) || attempt === TRIES) throw err;
      await sleep(Math.min(1000 * 2 ** (attempt - 1), 30_000));
    }
  }
}

// XMLHttpRequest, because fetch can't report upload progress.
function putChunk(url, data, sum, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    let timer;
    const alive = () => {
      clearTimeout(timer);
      timer = setTimeout(() => xhr.abort(), STALL);
    };
    xhr.open("PUT", url);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.setRequestHeader("X-CSRF-Token", session.csrf);
    xhr.setRequestHeader("X-Chunk-SHA256", sum);
    xhr.upload.onprogress = (e) => { alive(); onProgress(e.loaded); };
    xhr.onloadend = () => {
      clearTimeout(timer);
      if (xhr.status >= 200 && xhr.status < 300) return resolve();
      onProgress(0);
      let message = xhr.status ? `server error ${xhr.status}` : "connection lost";
      try { message = JSON.parse(xhr.responseText).error || message; } catch { /* not JSON */ }
      reject(new HttpError(xhr.status, message));
    };
    alive();
    xhr.send(data);
  });
}

async function sha256(buffer) {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", buffer));
  return Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function send(item) {
  const { file } = item;
  // Each piece grows by the encryption overhead to exactly chunkSize.
  const key = item.destination.publicKey;
  const step = key ? session.chunkSize - SEAL_OVERHEAD : session.chunkSize;
  const count = Math.ceil(file.size / step);
  const total = file.size + (key ? count * SEAL_OVERHEAD : 0);
  if (total > session.maxFileSize) throw new Error(`larger than ${size(session.maxFileSize)}`);
  // Fails here for folders and unreadable files, before anything is reserved.
  await file.slice(0, 1).arrayBuffer().catch(() => { throw new Error("can't be read (folders don't work)"); });
  const sealer = key && await newSealer(key).catch(() => { throw new Error("this browser is too old to encrypt files"); });
  const label = sealer
    ? { envelope: await sealer.envelope({ name: shorten(file.name), size: file.size, piece: step }) }
    : { name: file.name };
  const { id } = await retry(() => api("POST", "/api/uploads", { destination: item.destination.id, publicKey: key, size: total, ...label }));

  const sent = new Array(count).fill(0);
  let next = 0;
  let stop = false;
  const worker = async () => {
    while (next < count && !stop) {
      const n = next++;
      const start = n * step;
      const plain = await file.slice(start, start + step).arrayBuffer()
        .catch(() => { throw new Error("the file changed or can't be read any more"); });
      if (plain.byteLength !== Math.min(step, file.size - start)) throw new Error("the file changed");
      // Encrypted once and kept for retries, never encrypted again.
      const data = sealer ? await sealer.piece(n, plain) : plain;
      const sum = await sha256(data);
      const progress = (bytes) => {
        sent[n] = Math.min(bytes, plain.byteLength);
        item.show("uploading", sent.reduce((a, b) => a + b, 0));
      };
      await retry(() => putChunk(`/api/uploads/${id}/chunks/${n}`, data, sum, progress));
      progress(data.byteLength);
    }
  };
  await Promise.all(Array.from({ length: PARALLEL }, () => worker().catch((err) => { stop = true; throw err; })));

  item.show("checking", file.size);
  let { state } = await retry(() => api("POST", `/api/uploads/${id}/finish`));
  while (state === "finishing") {
    await sleep(1000);
    ({ state } = await retry(() => api("GET", `/api/uploads/${id}`)));
  }
  if (state !== "done") throw new Error("the server couldn't store the file");
}

// Very long names would not fit the envelope; the end matters for the type.
function shorten(name) {
  const chars = [...name];
  return chars.length > 300 ? [...chars.slice(0, 250), ...chars.slice(-50)].join("") : name;
}

async function run() {
  if (running) return;
  running = true;
  // Keeps a phone awake; not available everywhere, and not needed.
  const lock = await navigator.wakeLock?.request("screen").catch(() => null);
  while (queue.length) {
    const item = queue.shift();
    summary();
    try {
      await send(item);
      item.show("done", item.file.size);
    } catch (err) {
      item.show("failed", 0, err instanceof TypeError ? "connection lost" : err.message);
      if (err.status === 401) {
        for (const waiting of queue.splice(0)) waiting.show("failed", 0, "not sent: logged out");
        showLogin("Your session ended. Log in and add the failed files again.");
      }
    }
  }
  lock?.release();
  running = false;
  summary();
}

function add(files) {
  const destination = chosen();
  if (!destination) return;
  for (const file of files) queue.push(makeItem(file, destination));
  run();
}

function chosen() {
  const input = document.querySelector("#destinations input:checked");
  return session?.destinations.find((d) => d.id === input?.value);
}

function makeItem(file, destination) {
  const { label } = destination;
  const li = document.createElement("li");
  const name = Object.assign(document.createElement("div"), { className: "name", textContent: file.name });
  const bar = Object.assign(document.createElement("progress"), { max: Math.max(file.size, 1), value: 0 });
  bar.setAttribute("aria-label", file.name);
  const state = Object.assign(document.createElement("div"), { className: "state" });
  const left = document.createElement("span");
  const right = Object.assign(document.createElement("span"), { textContent: size(file.size) });
  state.append(left, right);
  li.append(name, bar, state);
  $("files").prepend(li);
  const item = {
    file,
    destination,
    show(kind, bytes, message) {
      li.className = kind;
      bar.value = bytes;
      sheet(kind === "uploading" || kind === "checking" ? bytes / Math.max(file.size, 1) : null);
      const percent = Math.floor(100 * bytes / Math.max(file.size, 1));
      left.textContent = {
        waiting: `Waiting, for ${label}`,
        uploading: `Sending to ${label}, ${percent}%`,
        checking: "Checking the file",
        done: `Delivered to the ${label} drop box`,
        failed: `Not sent: ${message}`,
      }[kind];
    },
  };
  item.show("waiting", 0);
  return item;
}

// The sheet of paper in the slot sinks with the progress of the current file.
function sheet(part) {
  const { style } = $("sheet");
  part === null ? style.removeProperty("--in") : style.setProperty("--in", `${Math.round(100 * part)}%`);
}

function size(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
  return `${bytes.toFixed(bytes < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}

function summary() {
  const n = queue.length;
  $("summary").textContent = running ? `Keep this page open.${n ? ` ${n} waiting.` : ""}` : "";
  $("logout").disabled = running;
}

function showLogin(message = "") {
  session = null;
  $("drop").hidden = $("account").hidden = true;
  $("login").hidden = false;
  $("username-field").hidden = $("login-hint").hidden = !accounts;
  $("username").required = accounts;
  $("login-error").textContent = message;
  $("summary").textContent = "";
  $(accounts && !$("username").value ? "username" : "password").focus();
}

function showLimit() {
  const encrypted = chosen()?.publicKey ? ". Encrypted before it leaves this device" : "";
  $("limit").textContent = `Up to ${size(session.maxFileSize)} per file${encrypted}`;
}

function showDrop(info) {
  session = info;
  const box = $("destinations");
  box.querySelectorAll("label").forEach((label) => label.remove());
  info.destinations.forEach((d, i) => {
    const label = document.createElement("label");
    const input = Object.assign(document.createElement("input"), { type: "radio", name: "destination", value: d.id, checked: i === 0 });
    label.append(input, d.label);
    box.append(label);
  });
  box.hidden = info.destinations.length < 2;
  showLimit();
  $("login").hidden = true;
  $("drop").hidden = $("account").hidden = false;
  $("who").textContent = accounts ? info.username : "";
  $("who").dataset.initial = $("who").textContent.slice(0, 1);
}

$("login").addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = e.target.querySelector("button");
  button.disabled = true;
  $("login-error").textContent = "";
  try {
    showDrop(await api("POST", "/api/login", { username: $("username").value, password: $("password").value }));
    $("password").value = "";
  } catch (err) {
    $("login-error").textContent = err instanceof TypeError ? "No connection to the server." : err.message;
    $("password").select();
  } finally {
    button.disabled = false;
  }
});
// The cookie can only be removed by the server, so its answer matters.
async function logout() {
  try {
    await api("POST", "/api/logout");
  } catch (err) {
    if (err.status === 401) return; // already logged out
    if (err.status !== 403) throw err;
    // Another tab logged in again, so this one has an old CSRF token.
    const info = await api("GET", "/api/info");
    if (!info.session) return;
    session = info.session;
    await api("POST", "/api/logout");
  }
}
$("logout").addEventListener("click", async () => {
  try {
    await logout();
  } catch {
    $("summary").textContent = "You are still logged in: log out failed. Try again.";
    return;
  }
  $("files").replaceChildren();
  showLogin();
});
$("destinations").addEventListener("change", showLimit);
$("picker").addEventListener("change", (e) => {
  add([...e.target.files]);
  e.target.value = "";
});
// Files dropped next to the box must not replace the page.
addEventListener("dragover", (e) => {
  e.preventDefault();
  $("drop").classList.add("over");
});
addEventListener("dragleave", (e) => { if (!e.relatedTarget) $("drop").classList.remove("over"); });
addEventListener("drop", (e) => {
  e.preventDefault();
  $("drop").classList.remove("over");
  if (session) add([...e.dataTransfer.files]);
});
addEventListener("beforeunload", (e) => { if (running) e.preventDefault(); });

api("GET", "/api/info").then((info) => {
  $("title").textContent = document.title = info.title;
  accounts = info.accounts;
  info.session ? showDrop(info.session) : showLogin();
}, () => showLogin("No connection to the server."));
