import { invoke } from '@tauri-apps/api/core';

function covers(parent: string, host: string) {
  return host === parent || host.endsWith('.' + parent);
}

// Conservative exclusions for regulator infrastructure, analytics and IP checks.
// Keep parent suffixes out too, since Direct includes every subdomain.
const excluded = [
  'rkn.gov.ru', 'rkn.ru', 'grfc.ru', 'nsdi.ru',
  'mc.yandex.ru', 'mc.yandex.com', 'metrika.yandex.ru', 'top-fwz1.mail.ru',
  'counter.yadro.ru', 'google-analytics.com', 'googletagmanager.com',
  'ipify.org', 'ipinfo.io', 'ifconfig.me', 'icanhazip.com', '2ip.ru', 'checkip.amazonaws.com'
];

export async function pageDomains(input: string, existing: string[], file?: File) {
  const value = input.trim();
  if (!value || /\s/.test(value)) throw 'Укажите один домен или ссылку.';
  let page: URL;
  try { page = new URL(/^https?:\/\//i.test(value) ? value : 'https://' + value); }
  catch { throw 'Проверьте ссылку.'; }
  const root = page.hostname.replace(/\.$/, '');
  const hosts = new Set<string>();
  function collect(raw: string, base?: URL) {
    if (hosts.size > 2000) throw 'Слишком много доменов. Выберите одну страницу.';
    try {
      const url = new URL(raw, base);
      const host = url.hostname.replace(/\.$/, '');
      if (/^(https?|wss?):$/.test(url.protocol) && host.includes('.') && !/^[\d.]+$/.test(host)
        && host.length <= 253 && host.split('.').every(label => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(label))
        && !covers(root, host)) hosts.add(host);
    } catch { /* Skip malformed resource URLs. */ }
  }

  if (file) {
    if (file.size > 32 * 1024 * 1024) throw 'Выберите HAR до 32 МБ без содержимого ответов.';
    let entries;
    try { entries = JSON.parse(await file.text()).log.entries; }
    catch { throw 'Не удалось прочитать HAR.'; }
    if (!Array.isArray(entries)) throw 'В HAR нет списка запросов.';
    const matches = entries.filter(entry => {
      try { return covers(root, new URL(entry.request.url).hostname); }
      catch { return false; }
    });
    if (!matches.length) throw 'В HAR нет запросов к указанному домену.';
    const pages = new Set(matches.map(entry => entry.pageref).filter(Boolean));
    if (pages.size > 1 || (!pages.size && entries.some(entry => entry?.pageref)))
      throw 'Запишите HAR только для одной страницы.';
    for (const entry of entries) {
      if (!pages.size || pages.has(entry?.pageref)) collect(entry?.request?.url);
    }
  } else {
    const [address, html] = await invoke<[string, string]>('page_html', { address: page.href });
    collect(address);
    // Template contents remain inert. Never attach them to the application DOM.
    const template = document.createElement('template');
    template.innerHTML = html;
    const doc = template.content;
    let base = new URL(address);
    const href = doc.querySelector('base[href]')?.getAttribute('href');
    if (href) {
      try { base = new URL(href, base); } catch { /* Use the response URL. */ }
    }
    for (const node of doc.querySelectorAll('[src],[poster],object[data],link[href],[srcset]')) {
      for (const key of ['src', 'poster', 'data']) {
        const raw = node.getAttribute(key);
        if (raw) collect(raw, base);
      }
      if (node.matches('link') && /\b(stylesheet|preload|modulepreload|icon|preconnect|dns-prefetch)\b/i.test(node.getAttribute('rel') || ''))
        collect(node.getAttribute('href') || '', base);
      for (const item of node.getAttribute('srcset')?.split(',') || []) collect(item.trim().split(/\s/)[0], base);
    }
    for (const node of doc.querySelectorAll('style,[style],script:not([src])')) {
      const code = node.matches('style,script') ? node.textContent : node.getAttribute('style');
      for (const match of (code || '').matchAll(/(?:url\(\s*|["'`])["']?((?:(?:https?|wss?):)?\/\/[^\s"'\x60()<>]+)/gi))
        collect(match[1], base);
    }
  }

  const candidates = [...hosts].filter(host => !existing.some(parent => covers(parent, host)));
  const domains = candidates.filter(host => !excluded.some(item => covers(item, host) || covers(host, item))).sort();
  return { domains, skipped: candidates.length - domains.length };
}
