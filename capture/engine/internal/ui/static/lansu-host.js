(() => {
  const rawMount = document.querySelector('meta[name="lansu-capture-mount"]')?.content;
  const mount = rawMount ? rawMount.replace(/\/+$/, '') : '';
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
  const rewriteLink = link => {
    const raw = link?.getAttribute?.('href');
    if (!raw || !raw.startsWith('/')) return;
    const orig = new URL(raw, location.href);
    const mapped = new URL(map(raw));
    if (mapped.href !== orig.href) link.setAttribute('href', mapped.pathname + mapped.search + mapped.hash);
  };
  document.addEventListener('click', event => { const link = event.target.closest?.('a[href]'); if (link) rewriteLink(link); }, true);
  const initLinks = () => {
    document.querySelectorAll('a[href^="/"]').forEach(rewriteLink);
    new MutationObserver(muts => {
      for (const m of muts) {
        if (m.type === 'attributes' && m.target instanceof HTMLAnchorElement) rewriteLink(m.target);
        else if (m.type === 'childList') m.addedNodes.forEach(n => {
          if (n instanceof HTMLAnchorElement) rewriteLink(n);
          else if (n instanceof Element) n.querySelectorAll?.('a[href^="/"]').forEach(rewriteLink);
        });
      }
    }).observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: ['href'] });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initLinks, { once: true });
  else initLinks();
})();
