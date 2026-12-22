// Service worker for ToChat web push. The server only ever sends a generic
// "New message" alert; message text never leaves E2E encryption.

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch (_) {
    data = { body: event.data ? event.data.text() : "" };
  }
  const title = data.title || "ToChat";
  const body = data.body || "New message";
  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      icon: "/app/icon-192.png",
      badge: "/app/icon-192.png",
      tag: "tochat",
      renotify: true,
      data: { url: "/app/", from: data.from ?? null },
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(
    (async () => {
      const clientList = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const client of clientList) {
        if (client.url.includes("/app/")) {
          client.postMessage({ type: "open-chat" });
          return client.focus();
        }
      }
      return self.clients.openWindow("/app/");
    })()
  );
});

self.addEventListener("pushsubscriptionchange", (event) => {
  // Re-subscribe with the same server key when the browser rotates it.
  event.waitUntil(
    (async () => {
      try {
        const response = await fetch("/app/vapid");
        const { key } = await response.json();
        if (!key || !event.oldSubscription) return;
        const padding = "=".repeat((4 - (key.length % 4)) % 4);
        const base64 = (key + padding).replace(/-/g, "+").replace(/_/g, "/");
        const raw = atob(base64);
        const applicationServerKey = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) applicationServerKey[i] = raw.charCodeAt(i);
        await event.target.subscribe({ userVisibleOnly: true, applicationServerKey });
      } catch (_) {}
    })()
  );
});
