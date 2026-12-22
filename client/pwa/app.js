import { b64encode, TextCipher } from "./crypto.js";

const SESSION_KEY = "tochat.session";
const PSK_KEY = "tochat.psk";
const PEERS_KEY = "tochat.peers";

const $ = (id) => document.getElementById(id);
const state = {
  ws: null,
  connected: false,
  authed: false,
  connecting: false,
  meId: null,
  meName: null,
  session: null,
  creds: null,
  remember: false,
  peers: new Map(),
  profiles: new Map(),
  messages: new Map(),
  unread: new Map(),
  currentPeer: null,
  pendingLookup: null,
  reconnectDelay: 1000,
  reconnectTimer: null,
  tokenFailures: 0,
  cipher: new TextCipher(""),
  pushSubscription: null,
};

// ---------- helpers -------------------------------------------------------

function wsUrl() {
  return `${location.origin.replace(/^https?:/, (s) => (s === "https:" ? "wss:" : "ws:"))}/login`;
}

function b64urlEncode(text) {
  const bytes = new TextEncoder().encode(text);
  return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomId() {
  return b64encode(crypto.getRandomValues(new Uint8Array(16)));
}

let toastTimer = null;
function toast(text) {
  const el = $("toast");
  el.textContent = text;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 3500);
}

function send(msg) {
  if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return false;
  state.ws.send(JSON.stringify(msg));
  return true;
}

function readSession() {
  try {
    const value = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
    if (!value || !value.token || !value.username) return null;
    if (value.expiresAt && value.expiresAt < Date.now()) {
      localStorage.removeItem(SESSION_KEY);
      return null;
    }
    return value;
  } catch (_) {
    return null;
  }
}

function loadPeers() {
  try {
    const list = JSON.parse(localStorage.getItem(PEERS_KEY) || "[]");
    for (const peer of list) {
      if (peer && Number.isInteger(peer.id)) {
        state.peers.set(peer.id, { id: peer.id, username: peer.username, online: false });
      }
    }
  } catch (_) {}
}

function savePeers() {
  const list = [...state.peers.values()].map((p) => ({ id: p.id, username: p.username }));
  localStorage.setItem(PEERS_KEY, JSON.stringify(list));
}

function messagesFor(peer) {
  let list = state.messages.get(peer);
  if (!list) {
    try {
      list = JSON.parse(localStorage.getItem(`tochat.msgs.${peer}`) || "[]");
    } catch (_) {
      list = [];
    }
    state.messages.set(peer, list);
  }
  return list;
}

function saveMessages(peer) {
  const list = state.messages.get(peer) || [];
  try {
    localStorage.setItem(`tochat.msgs.${peer}`, JSON.stringify(list));
  } catch (_) {
    const trimmed = list.slice(-100);
    try {
      localStorage.setItem(`tochat.msgs.${peer}`, JSON.stringify(trimmed));
    } catch (_) {}
  }
}

function storeMessage(peer, message) {
  const list = messagesFor(peer);
  const index = list.findIndex((m) => m.id === message.id);
  if (index >= 0) list[index] = { ...list[index], ...message };
  else list.push(message);
  list.sort((a, b) => a.ts - b.ts || (a.id < b.id ? -1 : 1));
  if (list.length > 300) list.splice(0, list.length - 300);
  saveMessages(peer);
}

function peerName(id) {
  const profile = state.profiles.get(id);
  const peer = state.peers.get(id);
  return (
    (profile && profile.display_name) ||
    (profile && profile.username) ||
    (peer && peer.username) ||
    `#${id}`
  );
}

function ensurePeer(id, username) {
  let peer = state.peers.get(id);
  if (!peer) {
    peer = { id, username: username || `#${id}`, online: false };
    state.peers.set(id, peer);
    savePeers();
  } else if (username && peer.username !== username && !state.profiles.get(id)?.display_name) {
    peer.username = username;
    savePeers();
  }
  return peer;
}

function formatTime(ts) {
  return new Date(ts).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
}

function applyProfile(profile) {
  if (!profile || typeof profile.user_id !== "number") return;
  const existing = state.profiles.get(profile.user_id) || {};
  state.profiles.set(profile.user_id, {
    ...existing,
    username: profile.username || existing.username,
    display_name: profile.display_name || null,
  });
  if (profile.user_id === state.meId && profile.username) state.meName = profile.username;
}

function decodePayload(kind, payload) {
  if (kind === "text" || !kind) {
    const decrypted = state.cipher.decrypt(payload);
    return decrypted !== null ? decrypted : payload;
  }
  if (kind === "image") return "[изображение]";
  if (kind === "audio") return "[аудио]";
  if (kind === "file") return "[файл]";
  return payload;
}

// ---------- connection ----------------------------------------------------

function disconnectSocket() {
  const ws = state.ws;
  state.ws = null;
  if (ws) {
    ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
    try {
      ws.close();
    } catch (_) {}
  }
  state.connected = false;
  state.authed = false;
  state.connecting = false;
}

function connect(auth) {
  clearTimeout(state.reconnectTimer);
  state.reconnectTimer = null;
  disconnectSocket();
  state.connecting = true;
  state.authAttempt = auth;
  updateStatus("подключение…");

  const protocols = ["tochat"];
  if (auth.token) protocols.push(`session.${auth.token}`);
  else protocols.push(`basic.${b64urlEncode(`${auth.username}:${auth.password}`)}`);
  protocols.push("offline");

  let ws;
  try {
    ws = new WebSocket(wsUrl(), protocols);
  } catch (_) {
    state.connecting = false;
    loginFailed("Не удалось открыть соединение");
    return;
  }
  state.ws = ws;
  ws.onmessage = (event) => {
    let msg;
    try {
      msg = JSON.parse(event.data);
    } catch (_) {
      return;
    }
    if (msg.type === "auth_ok") {
      onAuthOk(msg, auth);
    } else {
      onServerMessage(msg);
    }
  };
  ws.onclose = () => {
    if (state.ws !== ws) return;
    const wasAuthed = state.authed;
    state.ws = null;
    state.connected = false;
    state.authed = false;
    state.connecting = false;
    if (!wasAuthed) {
      if (auth.token) {
        // A rejected session and an unreachable server both surface as a
        // failed handshake, so retry a few times before declaring the
        // stored session dead.
        if (state.tokenFailures < 3) {
          state.tokenFailures++;
          updateStatus("подключение…");
          scheduleReconnect();
          return;
        }
        state.tokenFailures = 0;
        localStorage.removeItem(SESSION_KEY);
        state.session = null;
        state.reconnectDelay = 1000;
        if (state.creds) {
          connect({ username: state.creds.username, password: state.creds.password });
        } else {
          showLogin("Сессия истекла — войдите снова");
        }
      } else {
        loginFailed("Не удалось войти: неверный пароль, заявка не одобрена или сервер недоступен");
      }
      return;
    }
    updateStatus("соединение потеряно, переподключение…");
    scheduleReconnect();
  };
  ws.onerror = () => {};
}

function scheduleReconnect() {
  if (state.reconnectTimer) return;
  const delay = state.reconnectDelay;
  state.reconnectDelay = Math.min(state.reconnectDelay * 2, 8000);
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = null;
    if (state.authed || state.connecting) return;
    if (state.session) {
      connect({ token: state.session.token });
    } else if (state.creds) {
      connect({ username: state.creds.username, password: state.creds.password });
    }
  }, delay);
}

function reopenIfNeeded() {
  if (state.authed || state.connecting) return;
  if (state.session) {
    state.reconnectDelay = 1000;
    connect({ token: state.session.token });
  } else if (state.creds) {
    state.reconnectDelay = 1000;
    connect({ username: state.creds.username, password: state.creds.password });
  }
}

function onAuthOk(msg, auth) {
  state.connecting = false;
  state.connected = true;
  state.authed = true;
  state.tokenFailures = 0;
  state.meId = msg.user_id;
  state.meName = msg.username;
  state.reconnectDelay = 1000;
  if (auth.token) {
    // Reconnected with an existing session.
  } else {
    state.creds = { username: auth.username, password: auth.password };
    localStorage.setItem("tochat.user", auth.username);
  }
  if (msg.session_token && msg.session_expires_at) {
    state.session = {
      username: msg.username,
      token: msg.session_token,
      expiresAt: msg.session_expires_at,
    };
    if (state.remember) {
      localStorage.setItem(SESSION_KEY, JSON.stringify(state.session));
    } else {
      localStorage.removeItem(SESSION_KEY);
    }
  }
  hideLogin();
  showApp();
  updateStatus("в сети");
  if (msg.profile) applyProfile(msg.profile);
  renderAll();
  registerPushIfAvailable();
}

// ---------- server messages ------------------------------------------------

function onServerMessage(msg) {
  switch (msg.type) {
    case "peers": {
      for (const info of msg.peers || []) {
        ensurePeer(info.id, info.username);
        const profile = state.profiles.get(info.id) || {};
        state.profiles.set(info.id, { ...profile, username: info.username });
      }
      savePeers();
      renderSidebar();
      break;
    }
    case "pending_chats": {
      for (const peer of state.peers.values()) peer.pending = false;
      for (const info of msg.users || []) {
        const peer = ensurePeer(info.id, info.username);
        peer.pending = true;
      }
      savePeers();
      renderSidebar();
      break;
    }
    case "blocked":
      for (const info of msg.users || []) {
        const peer = state.peers.get(info.id);
        if (peer) peer.blocked = true;
      }
      renderSidebar();
      break;
    case "profile": {
      applyProfile({ user_id: msg.user_id, username: msg.username, display_name: msg.display_name });
      if (msg.user_id !== state.meId) {
        ensurePeer(msg.user_id, msg.username);
        if (
          state.pendingLookup &&
          state.pendingLookup.toLowerCase() === (msg.username || "").toLowerCase()
        ) {
          state.pendingLookup = null;
          openChat(msg.user_id);
        }
      }
      renderSidebar();
      renderChatHeader();
      break;
    }
    case "peer_online":
    case "status_update": {
      const peer = state.peers.get(msg.user_id);
      if (peer) {
        const status = msg.status || "online";
        peer.online = status !== "invisible";
        peer.status = status;
        renderSidebar();
        renderChatHeader();
      }
      break;
    }
    case "peer_offline": {
      const peer = state.peers.get(msg.user_id);
      if (peer) {
        peer.online = false;
        renderSidebar();
        renderChatHeader();
      }
      break;
    }
    case "message":
      handleIncoming(msg);
      break;
    case "send_rejected": {
      const list = messagesFor(msg.to);
      const item = list.find((m) => m.id === msg.id);
      if (item) {
        item.failed = true;
        item.failReason = msg.reason;
        saveMessages(msg.to);
        renderMessages();
        renderSidebar();
      }
      toast(
        msg.reason === "encryption_required"
          ? "Собеседник офлайн, а сообщение не зашифровано — не доставлено"
          : "Сообщение не доставлено"
      );
      break;
    }
    case "history_response":
      mergeHistory(msg.from, msg.messages || []);
      break;
    case "read_receipt": {
      const list = messagesFor(msg.from);
      let changed = false;
      for (const item of list) {
        if (item.out && item.ts <= msg.up_to_ts && !item.read) {
          item.read = true;
          changed = true;
        }
      }
      if (changed) {
        saveMessages(msg.from);
        if (state.currentPeer === msg.from) renderMessages();
      }
      break;
    }
    case "chat_left": {
      state.peers.delete(msg.peer);
      savePeers();
      if (state.currentPeer === msg.peer) closeChat();
      renderSidebar();
      break;
    }
    case "pull_history_request":
      answerHistoryPull(msg);
      break;
    case "error": {
      const text = msg.msg || "Ошибка";
      if (state.pendingLookup && /does not exist/i.test(text)) {
        toast(`Пользователь «${state.pendingLookup}» не найден`);
        state.pendingLookup = null;
      } else if (!/is offline, try again later/i.test(text)) {
        toast(text);
      }
      break;
    }
    case "close":
      toast(msg.reason || "Соединение закрыто сервером");
      break;
    default:
      break;
  }
}

function handleIncoming(msg) {
  const peer = msg.from;
  if (!state.peers.has(peer)) {
    ensurePeer(peer, state.profiles.get(peer)?.username || `#${peer}`);
  }
  const message = {
    id: msg.id,
    ts: msg.ts,
    from: msg.from,
    to: state.meId,
    text: decodePayload(msg.kind, msg.payload),
    out: false,
    read: state.currentPeer === peer,
  };
  storeMessage(peer, message);
  if (msg.queue_id != null) send({ type: "ack_delivery", queue_id: msg.queue_id });
  if (state.currentPeer === peer) {
    const list = messagesFor(peer);
    const lastTs = list.reduce((max, item) => Math.max(max, item.ts), 0);
    send({ type: "read_receipt", to: peer, up_to_ts: lastTs });
    renderMessages();
  } else {
    state.unread.set(peer, (state.unread.get(peer) || 0) + 1);
  }
  renderSidebar();
}

function mergeHistory(peer, entries) {
  if (!entries.length) return;
  if (!state.peers.has(peer)) ensurePeer(peer, `#${peer}`);
  for (const entry of entries) {
    if (!entry || !entry.id) continue;
    const kind = entry.kind || "text";
    const message = {
      id: entry.id,
      ts: entry.ts,
      from: entry.from,
      to: entry.to,
      text: decodePayload(kind, entry.payload),
      out: entry.from === state.meId,
      read: entry.from === state.meId,
    };
    storeMessage(peer, message);
  }
  if (state.currentPeer === peer) renderMessages();
  renderSidebar();
}

function answerHistoryPull(request) {
  const peer = request.from;
  const entries = messagesFor(peer)
    .filter((m) => m.ts > (request.since || 0) && (!request.before || m.ts < request.before))
    .slice(-200)
    .map((m) => ({
      id: m.id,
      from: m.out ? state.meId : peer,
      to: m.out ? peer : state.meId,
      ts: m.ts,
      edit_ts: m.ts,
      kind: "text",
      payload: m.text,
    }));
  send({ type: "history_response", to: peer, messages: entries, done: true });
}

// ---------- rendering ------------------------------------------------------

function renderAll() {
  renderSidebar();
  renderChatHeader();
  renderMessages();
  renderEncNote();
  updatePushStatus();
}

function renderSidebar() {
  const list = $("peer-list");
  list.textContent = "";
  const ids = new Set(state.peers.keys());
  for (const peer of state.messages.keys()) ids.add(peer);
  const rows = [...ids]
    .map((id) => {
      const peer = state.peers.get(id) || { id, username: `#${id}` };
      const messages = messagesFor(id);
      const last = messages[messages.length - 1];
      return { peer, last };
    })
    .sort((a, b) => (b.last ? b.last.ts : 0) - (a.last ? a.last.ts : 0));

  if (!rows.length) {
    const li = document.createElement("li");
    li.className = "empty";
    li.textContent = "Чатов пока нет. Введите имя пользователя выше.";
    list.appendChild(li);
    return;
  }

  for (const { peer, last } of rows) {
    const li = document.createElement("li");
    li.dataset.peer = String(peer.id);

    const avatar = document.createElement("div");
    avatar.className = "avatar";
    avatar.textContent = peerName(peer.id).replace(/^[@#]/, "").slice(0, 1).toUpperCase();
    li.appendChild(avatar);

    const meta = document.createElement("div");
    meta.className = "meta";
    const name = document.createElement("div");
    name.className = "name";
    const nameText = document.createElement("span");
    nameText.textContent = peerName(peer.id);
    name.appendChild(nameText);
    if (peer.online) {
      const dot = document.createElement("span");
      dot.className = "dot";
      name.appendChild(dot);
    }
    if (peer.pending) {
      const tag = document.createElement("span");
      tag.className = "tag";
      tag.textContent = "запрос";
      name.appendChild(tag);
    }
    meta.appendChild(name);
    const preview = document.createElement("div");
    preview.className = "preview";
    preview.textContent = last ? `${last.out ? "Вы: " : ""}${last.text}` : "";
    meta.appendChild(preview);
    li.appendChild(meta);

    const unread = state.unread.get(peer.id) || 0;
    if (unread > 0) {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = String(unread);
      li.appendChild(badge);
    }
    li.addEventListener("click", () => openChat(peer.id));
    list.appendChild(li);
  }
}

function renderChatHeader() {
  if (state.currentPeer == null) {
    $("chat-title").textContent = "ToChat";
    $("back-btn").hidden = true;
    return;
  }
  const peer = state.peers.get(state.currentPeer);
  $("chat-title").textContent = peerName(state.currentPeer);
  $("back-btn").hidden = false;
  const sub = $("conn-status");
  if (peer && peer.online) {
    sub.textContent = "в сети";
    sub.classList.add("online");
  } else {
    sub.textContent = state.authed ? "не в сети" : "подключение…";
    sub.classList.remove("online");
  }
}

function renderMessages() {
  const box = $("messages");
  box.textContent = "";
  const peer = state.currentPeer;
  if (peer == null) return;
  for (const message of messagesFor(peer)) {
    const el = document.createElement("div");
    el.className = `msg ${message.out ? "out" : ""} ${message.failed ? "failed" : ""}`.trim();
    const body = document.createElement("span");
    body.textContent = message.text;
    el.appendChild(body);
    const stamp = document.createElement("span");
    stamp.className = "stamp";
    stamp.textContent =
      formatTime(message.ts) +
      (message.out ? (message.failed ? " · не доставлено" : message.read ? " · прочитано" : " · отправлено") : "");
    el.appendChild(stamp);
    box.appendChild(el);
  }
  box.scrollTop = box.scrollHeight;
}

function renderEncNote() {
  const note = $("enc-note");
  if (!note) return;
  note.hidden = state.cipher.enabled || state.currentPeer == null;
}

function updateStatus(text) {
  const sub = $("conn-status");
  if (!sub) return;
  sub.textContent = text;
  sub.classList.toggle("online", text === "в сети");
}

// ---------- navigation -----------------------------------------------------

function openChat(peerId) {
  if (!state.peers.has(peerId)) ensurePeer(peerId, `#${peerId}`);
  state.currentPeer = peerId;
  state.unread.set(peerId, 0);
  $("list-pane").hidden = true;
  $("chat-pane").hidden = false;
  renderSidebar();
  renderChatHeader();
  renderMessages();
  renderEncNote();
  const list = messagesFor(peerId);
  const lastIncoming = list.reduce((max, m) => (m.out ? max : Math.max(max, m.ts)), 0);
  if (lastIncoming > 0) send({ type: "read_receipt", to: peerId, up_to_ts: lastIncoming });
  send({ type: "pull_history", from: peerId, since: 0, limit: 100 });
  $("composer-input").focus({ preventScroll: true });
}

function closeChat() {
  state.currentPeer = null;
  $("chat-pane").hidden = true;
  $("list-pane").hidden = false;
  renderChatHeader();
  renderSidebar();
}

// ---------- login / logout -------------------------------------------------

function showLogin(errorText) {
  $("app-view").hidden = true;
  $("login-view").hidden = false;
  if (errorText) loginFailed(errorText);
}

function loginFailed(text) {
  const error = $("login-error");
  error.textContent = text;
  error.hidden = false;
  $("login-submit").disabled = false;
}

function hideLogin() {
  $("login-error").hidden = true;
  $("login-submit").disabled = false;
  $("login-view").hidden = true;
  $("login-password").value = "";
}

function showApp() {
  $("app-view").hidden = false;
}

async function logout() {
  try {
    const reg = "serviceWorker" in navigator ? await navigator.serviceWorker.getRegistration("/app/") : null;
    const sub = state.pushSubscription || (reg && (await reg.pushManager.getSubscription()));
    if (sub) {
      if (state.authed) send({ type: "unregister_push", token: JSON.stringify(sub.toJSON()) });
      await sub.unsubscribe().catch(() => {});
    }
  } catch (_) {}
  localStorage.removeItem(SESSION_KEY);
  state.session = null;
  state.creds = null;
  state.remember = false;
  setTimeout(() => {
    disconnectSocket();
    location.reload();
  }, 150);
}

// ---------- push -----------------------------------------------------------

async function ensureServiceWorker() {
  if (!("serviceWorker" in navigator)) return null;
  try {
    return await navigator.serviceWorker.register("/app/sw.js", { scope: "/app/" });
  } catch (error) {
    console.warn("[push] service worker registration failed", error);
    return null;
  }
}

function urlBase64ToUint8Array(base64String) {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function pushSupported() {
  return "Notification" in window && "PushManager" in window && "serviceWorker" in navigator;
}

function registerPushSubscription(sub) {
  if (!state.authed) return;
  send({ type: "register_push", provider: "webpush", token: JSON.stringify(sub.toJSON()) });
}

async function enablePush() {
  if (!pushSupported()) {
    toast("Push не поддерживается. На iPhone добавьте ToChat на экран «Домой» и откройте с иконки (iOS 16.4+).");
    return;
  }
  let permission = Notification.permission;
  if (permission !== "granted") {
    permission = await Notification.requestPermission();
  }
  if (permission !== "granted") {
    updatePushStatus();
    toast("Уведомления запрещены в настройках");
    return;
  }
  try {
    const reg = await ensureServiceWorker();
    if (!reg) throw new Error("no service worker");
    const response = await fetch("/app/vapid");
    const { key } = await response.json();
    if (!key) throw new Error("no VAPID key");
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(key),
      });
    }
    state.pushSubscription = sub;
    registerPushSubscription(sub);
    updatePushStatus();
    toast("Уведомления включены");
  } catch (error) {
    console.warn("[push] subscribe failed", error);
    toast("Не удалось включить уведомления");
  }
}

async function registerPushIfAvailable() {
  if (!pushSupported() || Notification.permission !== "granted") return;
  try {
    const reg = await ensureServiceWorker();
    if (!reg) return;
    await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.getSubscription();
    if (sub) {
      state.pushSubscription = sub;
      registerPushSubscription(sub);
    }
  } catch (error) {
    console.warn("[push] re-register failed", error);
  }
}

async function updatePushStatus() {
  const el = $("push-status");
  if (!el) return;
  const standalone =
    window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
  const parts = [];
  if (!pushSupported()) {
    parts.push("Браузер не поддерживает Web Push.");
  } else {
    parts.push(`Разрешение: ${Notification.permission}.`);
    try {
      const reg = await navigator.serviceWorker.getRegistration("/app/");
      const sub = reg && (await reg.pushManager.getSubscription());
      parts.push(sub ? "Подписка активна." : "Подписка ещё не оформлена.");
    } catch (_) {}
  }
  if (/iPhone|iPad|iPod/.test(navigator.userAgent) && !standalone) {
    parts.push("На iOS уведомления работают только у приложения, добавленного на экран «Домой».");
  }
  el.textContent = parts.join(" ");
}

// ---------- settings -------------------------------------------------------

function openSettings() {
  $("psk-input").value = localStorage.getItem(PSK_KEY) || "";
  $("settings-panel").hidden = false;
  updatePushStatus();
}

function closeSettings() {
  $("settings-panel").hidden = true;
}

function savePsk() {
  const value = $("psk-input").value.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(value)) {
    toast("Ключ должен состоять из 64 hex-символов");
    return;
  }
  localStorage.setItem(PSK_KEY, value);
  state.cipher = new TextCipher(value);
  renderEncNote();
  toast("Ключ шифрования сохранён");
  closeSettings();
}

function clearPsk() {
  localStorage.removeItem(PSK_KEY);
  $("psk-input").value = "";
  state.cipher = new TextCipher("");
  renderEncNote();
  toast("Ключ шифрования удалён");
}

// ---------- wiring ---------------------------------------------------------

function bindDom() {
  $("login-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const username = $("login-username").value.trim();
    const password = $("login-password").value;
    if (!username || !password) return;
    state.remember = $("login-remember").checked;
    $("login-error").hidden = true;
    $("login-submit").disabled = true;
    connect({ username, password });
  });

  $("new-chat-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const input = $("new-chat-name");
    const name = input.value.trim();
    if (!name) return;
    if (!state.authed) {
      toast("Нет соединения с сервером");
      return;
    }
    for (const peer of state.peers.values()) {
      if (peer.username && peer.username.toLowerCase() === name.toLowerCase()) {
        input.value = "";
        openChat(peer.id);
        return;
      }
    }
    state.pendingLookup = name;
    send({ type: "get_profile", username: name });
    input.value = "";
  });

  $("back-btn").addEventListener("click", closeChat);

  $("composer").addEventListener("submit", (event) => {
    event.preventDefault();
    const input = $("composer-input");
    const text = input.value.trim();
    if (!text || state.currentPeer == null) return;
    if (!state.authed) {
      toast("Нет соединения с сервером");
      return;
    }
    const encrypted = state.cipher.enabled;
    const payload = encrypted ? state.cipher.encrypt(text) : text;
    if (encrypted && !payload) {
      toast("Ошибка шифрования сообщения");
      return;
    }
    const id = randomId();
    const ts = Date.now();
    const peer = state.currentPeer;
    storeMessage(peer, { id, ts, from: state.meId, to: peer, text, out: true, read: false });
    send({ type: "send", to: peer, id, ts, kind: "text", payload, encrypted });
    input.value = "";
    input.style.height = "auto";
    renderMessages();
    renderSidebar();
  });

  const input = $("composer-input");
  input.addEventListener("input", () => {
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, 120) + "px";
  });
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      $("composer").requestSubmit();
    }
  });

  $("settings-btn").addEventListener("click", openSettings);
  $("settings-close").addEventListener("click", closeSettings);
  $("settings-panel").addEventListener("click", (event) => {
    if (event.target === $("settings-panel")) closeSettings();
  });
  $("psk-save").addEventListener("click", savePsk);
  $("psk-clear").addEventListener("click", clearPsk);
  $("open-settings-inline").addEventListener("click", openSettings);
  $("push-btn").addEventListener("click", enablePush);
  $("push-enable").addEventListener("click", enablePush);
  $("logout-btn").addEventListener("click", logout);

  window.addEventListener("online", reopenIfNeeded);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") reopenIfNeeded();
  });
  navigator.serviceWorker?.addEventListener?.("message", (event) => {
    if (event.data && event.data.type === "open-chat") reopenIfNeeded();
  });
}

async function init() {
  bindDom();
  loadPeers();
  state.cipher = new TextCipher(localStorage.getItem(PSK_KEY) || "");
  $("login-username").value = localStorage.getItem("tochat.user") || "";
  ensureServiceWorker();
  const stored = readSession();
  if (stored) {
    state.session = stored;
    state.remember = true;
    state.connecting = true;
    updateStatus("подключение…");
    connect({ token: stored.token });
  }
}

init();
