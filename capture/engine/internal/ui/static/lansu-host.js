(() => {
  const mount = document.querySelector('meta[name="lansu-capture-mount"]')?.content;
  if (!mount) return;
  const map = value => {
    const url = new URL(String(value), location.href);
    if (url.origin === location.origin && (url.pathname.startsWith('/api/') || url.pathname === '/health' || url.pathname === '/ca.pem' || url.pathname === '/capx-ca.pem' || url.pathname === '/disclaimer.html')) url.pathname = mount + url.pathname;
    return url.href;
  };
  const fetch = window.fetch.bind(window);
  window.fetch = (input, options) => fetch(input instanceof Request ? new Request(map(input.url), input) : map(input), options);
  const EventSource = window.EventSource;
  window.EventSource = class extends EventSource { constructor(url, options) { super(map(url), options); } };
  const open = window.open.bind(window);
  window.open = (url, ...options) => open(url ? map(url) : url, ...options);
  document.addEventListener('click', event => { const link = event.target.closest?.('a[href]'); if (link) { const mapped = map(link.href); if (mapped !== link.href) link.href = mapped; } }, true);
})();
