/* GCI Android/browser Web Push service worker. */
self.addEventListener("push", event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (_) {}
  const title = data.title || "GCI Intelligence Alert";
  const options = {
    body: data.body || "New GCI intelligence is available.",
    icon: "/global-cyber-intelligence-command-center/assets/gci-icon-192.png",
    badge: "/global-cyber-intelligence-command-center/assets/gci-badge-72.png",
    data: { url: data.url || "https://shakib316.github.io/global-cyber-intelligence-command-center/" },
    tag: "gci-intelligence",
    renotify: false
  };
  event.waitUntil(self.registration.showNotification(title, options));
});
self.addEventListener("notificationclick", event => {
  event.notification.close();
  const target = event.notification.data && event.notification.data.url;
  event.waitUntil(clients.matchAll({ type: "window", includeUncontrolled: true }).then(list => {
    for (const client of list) {
      if ("focus" in client) { client.navigate(target); return client.focus(); }
    }
    return clients.openWindow(target);
  }));
});
