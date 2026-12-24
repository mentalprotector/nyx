<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { getVersion } from '@tauri-apps/api/app';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { pageDomains } from './pageDomains';
  import NightSky from './NightSky.svelte';
  import Icon from './Icon.svelte';
  type Settings = { dns_ipv4_only: boolean; checks_via_vpn: boolean; auto_connect: boolean; auto_start: boolean; selected: string; route_mode: string; refresh_hours: number };
  type Server = { id: string; subscription_id: string; name: string; protocol: string; latency_ms: number | null; speed_mbps: number | null; available: boolean | null; last_error: string | null };
  type ImportReport = { added: number; skipped: number; reasons: Record<string, number> };
  type Subscription = { id: string; name: string; count: number; updated_at: number; import: ImportReport };
  type Rule = { id: string; kind: string; value: string; action: string };
  type Snapshot = { subscriptions: Subscription[]; servers: Server[]; rules: Rule[]; settings: Settings; pending: boolean; testing: boolean };
  type Status = { phase: string; server: string | null; error: string | null; service_ready: boolean; retry_in: number; version: string };
  const defaults: Settings = { dns_ipv4_only: false, checks_via_vpn: false, auto_start: false, auto_connect: false, selected: 'auto', route_mode: 'all', refresh_hours: 12 };
  let data: Snapshot = { subscriptions: [], servers: [], rules: [], settings: defaults, pending: false, testing: false };
  let status: Status = { phase: 'disconnected', server: null, error: null, service_ready: false, retry_in: 0, version: '' };
  let appVersion = '', refreshProgress = '';
  let ready = false, busy = '', notice = '', noticeError = false, page = 'servers', query = '', filter = '', settingsDirty = false;
  let sortBy: 'latency' | 'speed' | '' = '', sortDirection: 'asc' | 'desc' = 'asc';
  let settings = { ...defaults }, logs: [number, string][] = [];
  let draft: Rule[] = [], mode = 'all', ruleError = '';
  $: connectionSettingsChanged = settings.checks_via_vpn !== data.settings.checks_via_vpn
    || settings.dns_ipv4_only !== data.settings.dns_ipv4_only;
  $: dirty = mode !== data.settings.route_mode || JSON.stringify(draft) !== JSON.stringify(data.rules);
  let domainInput = '', appPath = '', pickFile = false;
  let runningApps: { name: string; path: string }[] = [];
  let loadingApps = false, appsError = '';
  let modal: HTMLDialogElement, modalKind = '', modalId = '', modalName = '', modalUrl = '', modalValue = '', ruleKind = 'domain', ruleAction = 'direct';
  $: if (modalKind === 'rule' && ruleKind === 'process' && !pickFile) void loadApplications();
  const pages = [{ id: 'servers', name: 'Серверы' }, { id: 'subscriptions', name: 'Подписки' }, { id: 'rules', name: 'Правила' }, { id: 'settings', name: 'Настройки' }, { id: 'logs', name: 'Журнал' }];
  const phases: Record<string, string> = { disconnected: 'Отключено', disconnecting: 'Отключение', connecting: 'Подключение', connected: 'Подключено', reconnecting: 'Переподключение', error: 'Ошибка' };
  $: active = ['connected', 'connecting', 'reconnecting'].includes(status.phase);
  $: connecting = status.phase === 'connecting' || status.phase === 'reconnecting';
  $: pose = connecting || status.phase === 'disconnecting' ? 'connecting'
    : status.phase === 'error' || status.error ? 'error' : active ? 'connected' : 'disconnected';
  $: portraitRow = active && status.server ? status.server : data.settings.selected;
  $: actionLabel = active ? 'Отключить' : 'Подключить';
  $: serviceOutdated = !!appVersion && status.service_ready && status.version !== appVersion;
  $: visible = data.servers.filter(s => (!filter || s.subscription_id === filter) && s.name.toLowerCase().includes(query.toLowerCase()));
  $: sortedVisible = sortBy ? [...visible].sort((a, b) => {
    const left = sortBy === 'latency' ? a.latency_ms : a.speed_mbps;
    const right = sortBy === 'latency' ? b.latency_ms : b.speed_mbps;
    if (left === null) return right === null ? 0 : 1;
    if (right === null) return -1;
    const order = left - right;
    return sortDirection === 'asc' ? order : -order;
  }) : visible;
  $: selectedName = data.settings.selected === 'auto' ? 'Автовыбор' : data.servers.find(s => s.id === data.settings.selected)?.name;
  $: displayName = (active && data.servers.find(s => s.id === status.server)?.name)
    || (data.servers.length ? selectedName || 'VPN' : 'Nyx');
  function message(text: string, error = false) { notice = text; noticeError = error; }
  async function reload() { const next = await invoke<Snapshot>('snapshot');
    if (!dirty) { draft = next.rules; mode = next.settings.route_mode; }
    data = next; if (!settingsDirty) settings = { ...data.settings }; }
  async function perform(key: string, action: () => Promise<void>) {
    if (busy) return;
    busy = key; notice = '';
    try { await action(); return true; } catch (error) { message(String(error), true); return false; } finally { busy = ''; }
  }
  async function connect(force = false) {
    await perform('connection', async () => {
      const previous = status;
      status = { ...status, phase: active && !force ? 'disconnecting' : 'connecting', retry_in: 0, error: null };
      try {
        status = await invoke<Status>('set_connection', { enabled: force || !['connected', 'connecting', 'reconnecting'].includes(previous.phase) });
        data = { ...data, pending: false };
      }
      catch (error) { status = previous; throw error; }
    });
  }
  async function choose(id: string) {
    await perform('selection', async () => { await invoke('save_settings', { settings: { ...data.settings, selected: id } }); await reload(); });
  }
  function sortServers(by: 'latency' | 'speed') {
    if (sortBy === by) sortDirection = sortDirection === 'asc' ? 'desc' : 'asc';
    else { sortBy = by; sortDirection = by === 'latency' ? 'asc' : 'desc'; }
  }
  function open(kind: string, id = '', name = '', value = '') {
    resetAnalysis();
    domainInput = ''; ruleError = ''; modalKind = kind; modalId = id; modalName = name; modalUrl = ''; modalValue = value;
    ruleKind = 'domain'; ruleAction = 'direct';
    if (kind === 'rule' && id) { const r = draft.find(r => r.id === id)!; ruleKind = r.kind; ruleAction = r.action; modalValue = r.value; }
    pickFile = ruleKind === 'process';
    appPath = pickFile ? modalValue : '';
    if (pickFile) modalValue = '';
    modal.showModal();
  }
  function appName(path: string) { return path.split(/[\\/]/).pop() || path; }
  function appKey(path: string) { return path.trim().replace(/\//g, '\\').toLowerCase(); }
  async function loadApplications() {
    if (loadingApps) return;
    loadingApps = true;
    appsError = '';
    try { runningApps = await invoke<typeof runningApps>('running_applications'); }
    catch (error) { appsError = String(error); runningApps = []; }
    finally { loadingApps = false; }
  }
  $: selectedApp = runningApps.find(app => appKey(app.path) === appKey(appPath));
  $: missingApp = modalKind === 'rule' && ruleKind === 'process' && !pickFile && (loadingApps || !selectedApp);
  async function chooseApplication() {
    ruleError = '';
    try {
      const file = await invoke<string | null>('choose_application');
      if (file) appPath = file;
    } catch (error) { ruleError = String(error); }
  }
  let analysisId = 0, analyzing = false, analysisNote = '';
  let suggestions: string[] = [], selectedDomains: string[] = [];
  let harInput: HTMLInputElement;

  function resetAnalysis() {
    analysisId++;
    analyzing = false;
    analysisNote = ruleError = '';
    suggestions = [];
    selectedDomains = [];
  }
  async function analyze(file?: File) {
    resetAnalysis();
    const id = analysisId;
    analyzing = true;
    try {
      const existing = draft.filter(rule => rule.kind === 'domain').map(rule => domain(rule.value).replace(/^\*\./, ''));
      const { domains, skipped } = await pageDomains(domainInput, existing, file);
      if (id !== analysisId) return;
      suggestions = domains;
      analysisNote = (domains.length ? 'Новых доменов: ' + domains.length : 'Новых доменов нет.')
        + (skipped ? ' Исключено фильтром: ' + skipped : '');
    } catch (error) {
      if (id === analysisId) ruleError = String(error);
    } finally {
      if (id === analysisId) analyzing = false;
    }
  }
  function addDomains() {
    const actions = new Map<string, string>();
    for (const rule of draft) {
      if (rule.kind !== 'domain') continue;
      const key = domain(rule.value).replace(/^\*\./, '');
      if (!actions.has(key)) actions.set(key, rule.action);
    }
    const additions: Rule[] = [];
    let duplicates = 0;
    const lines = ruleAction === 'direct' ? [domainInput, ...selectedDomains].join('\n') : domainInput;
    for (const [index, line] of lines.split(/\r?\n/).entries()) {
      const input = line.trim();
      if (!input) continue;
      const value = domain(input).replace(/^\*\./, '');
      if (!value || /\s/.test(input) || /^(?!https?:)[a-z][a-z0-9+.-]*:\/\//i.test(input)
        || value.length > 253 || value.split('.').some(label => !/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(label))) {
        throw 'Строка ' + (index + 1) + '. Проверьте домен или ссылку.';
      }
      if (actions.has(value)) {
        if (actions.get(value) !== ruleAction) throw 'Строка ' + (index + 1) + '. Для ' + value + ' уже задано другое действие.';
        duplicates++;
        continue;
      }
      actions.set(value, ruleAction);
      additions.push({ id: crypto.randomUUID(), kind: 'domain', value, action: ruleAction });
    }
    if (!additions.length) throw duplicates ? 'Все домены уже добавлены.' : 'Введите домен или ссылку.';
    if (draft.length + additions.length > 2000) throw 'Можно сохранить до 2000 правил.';
    draft = [...draft, ...additions];
    message('Добавлено доменов: ' + additions.length + (duplicates ? ' · Пропущено повторов: ' + duplicates : ''));
  }
  async function submitModal(event: SubmitEvent) {
    event.preventDefault();
    if (modalKind === 'rule') {
      if (!modalId && ruleKind === 'domain') {
        try { addDomains(); }
        catch (error) { ruleError = String(error); return; }
        modal.close();
        return;
      }
      const rule = { id: modalId || crypto.randomUUID(), kind: ruleKind, value: ruleKind === 'domain' ? domain(modalValue) : modalValue.trim(), action: ruleAction };
      if (rule.kind === 'process') {
        if (missingApp) return;
        rule.value = appPath.trim().replace(/^"(.+)"$/, '$1').replace(/\//g, '\\');
        const index = draft.findIndex(r => r.kind === 'process' && r.id !== rule.id && appKey(r.value) === appKey(rule.value));
        if (index >= 0) {
          ruleError = 'Приложение уже в списке. Измените действие в правиле №' + (index + 1) + '.';
          return;
        }
      }
      try { await invoke('check_rule', { rule }); }
      catch (error) { ruleError = String(error); return; }
      if (modalId) draft = draft.map(r => r.id === modalId ? rule : r);
      else if (rule.kind === 'process') draft = [rule, ...draft];
      else draft = [...draft, rule];
      modal.close();
      return;
    }
    const ok = await perform('modal', async () => {
      if (modalKind === 'subscription') {
        const report = await invoke<ImportReport>('add_subscription', { name: modalName, url: modalUrl });
        if (report.skipped) message(`Добавлено: ${report.added} · Пропущено: ${report.skipped}`);
      } else if (modalKind === 'rename') { await invoke('edit_subscription', { id: modalId, name: modalName, remove: false }); }
      else if (modalKind === 'delete-subscription') { await invoke('edit_subscription', { id: modalId, name: null, remove: true }); if (filter === modalId) filter = ''; }
      await reload();
    });
    if (ok) modal.close();
  }
  async function update(id: string) { await perform(id, async () => { const report = await invoke<ImportReport>('update_subscription', { id }); await reload(); if (report.skipped) message(`Обновлено: ${report.added} · Пропущено: ${report.skipped}`); }); }
  async function refreshAndCheck() {
    if (busy || data.testing || refreshProgress) return;
    notice = '';
    try {
      const failures: string[] = [];
      let updated = 0, checked = 0;
      const subscriptions = data.subscriptions;
      for (const [index, sub] of subscriptions.entries()) {
        const position = `${index + 1} из ${subscriptions.length}`;
        refreshProgress = `Обновление ${position}…`;
        try {
          await invoke<ImportReport>('update_subscription', { id: sub.id });
          updated++;
          await reload();
          const ids = data.servers.filter(server => server.subscription_id === sub.id).map(server => server.id);
          if (ids.length) {
            refreshProgress = `Проверка ${position} · серверов: ${ids.length}`;
            try {
              await invoke('test_servers', { ids, speed: false });
              checked += ids.length;
            } catch (error) { failures.push(`${sub.name}: проверка — ${String(error)}`); }
          }
        } catch (error) { failures.push(`${sub.name}: обновление — ${String(error)}`); }
      }
      await reload();
      const summary = `Обновлено подписок: ${updated} · Проверено серверов: ${checked}`;
      message(failures.length ? `${summary}. ${failures.join('; ')}` : summary, failures.length > 0);
    } catch (error) { message(String(error), true); }
    finally { refreshProgress = ''; }
  }
  function domain(input: string) {
    const value = input.trim().replace(/\\/g, '/');
    try {
      const url = new URL(/^https?:\/\//i.test(value) ? value : 'https://' + value.replace(/^\/+/, ''));
      return url.hostname.replace(/\.$/, '');
    } catch { return ''; }
  }
  async function saveChanges() {
    const routing = page === 'rules';
    const reconnect = active && (routing || connectionSettingsChanged);
    const saved = await perform('save', async () => {
      if (routing) await invoke('save_rules', { rules: draft, mode });
      else {
        await invoke('save_settings', { settings: { ...settings, selected: data.settings.selected, route_mode: data.settings.route_mode } });
        settingsDirty = false;
      }
      await reload();
    });
    if (saved && reconnect) await connect(true);
  }
  function changeRules(rules: Rule[]) { draft = rules; }
  function moveRule(index: number, direction: number) { const rules = [...draft]; [rules[index], rules[index + direction]] = [rules[index + direction], rules[index]]; void changeRules(rules); }
  async function test(ids: string[], speed = false) {
    if (data.testing) return;
    data.testing = true;
    try { await invoke('test_servers', { ids, speed }); await reload(); }
    catch (error) { message(String(error), true); } finally { data.testing = false; }
  }
  async function navigate(id: string) { page = id; if (id === 'logs') { try { logs = await invoke('get_logs'); } catch (e) { message(String(e), true); } } }
  function date(value: number) { return new Date(value * 1000).toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }); }
  onMount(() => {
    const cleanup: UnlistenFn[] = []; let closed = false;
    const addListener = async <T,>(name: string, callback: (payload: T) => void) => {
      const fn = await listen<T>(name, event => callback(event.payload)); if (closed) fn(); else cleanup.push(fn);
    };
    void (async () => {
      try {
        await Promise.all([
          getVersion().then(value => appVersion = value),
          addListener<Status>('status', value => { if (busy !== 'connection') status = value; }),
          addListener('data-changed', () => { void reload().catch(e => message(String(e), true)); }),
          addListener<string>('operation-error', value => message(value, true)),
          reload()
        ]);
        ready = true;
      } catch (error) { message(String(error), true); }
    })();
    return () => { closed = true; cleanup.forEach(fn => fn()); };
  });
</script>

{#snippet portrait()}
  <img class="mini-nyx" src={`/nyx/nyx-${pose}-64.png`}
    srcset={`/nyx/nyx-${pose}-64.png 2x, /nyx/nyx-${pose}-128.png 4x`}
    width="32" height="32" alt={phases[status.phase]}/>
{/snippet}

<div class="shell">
  <header data-phase={pose}>
    <NightSky/>
    <nav aria-label="Разделы">
      <span class="brand">Nyx</span>
      {#each pages as item}
        <button class:chosen={page === item.id} aria-current={page === item.id ? 'page' : undefined} onclick={() => navigate(item.id)}>
          <Icon name={item.id} size={16}/>{item.name}{#if item.id === 'subscriptions' && data.subscriptions.length}<small>{data.subscriptions.length}</small>{/if}
        </button>
      {/each}
    </nav>
    <div class="muse" aria-hidden="true">
      <img class="orbit" class:spinning={connecting} src="/nyx/nyx-orbit.svg" alt=""/>
      {#each ['connected', 'connecting', 'disconnected', 'error'] as state}
        <img class:shown={pose === state} src={`/nyx/nyx-${state}.png`} alt=""/>
      {/each}
    </div>
    <div class="connection">
      <label class="power" for="vpn-toggle">
        <img src="/nyx/moon.svg" alt=""/>
      </label>
      <div class="connection-info">
        <div class="phase" role="status">{phases[status.phase] || 'Отключено'}{status.retry_in ? ` · ${status.retry_in} с` : ''}</div>
        <div class="connection-name" title={displayName}>{displayName}</div>
        <button id="vpn-toggle" class="vpn-toggle" aria-label={actionLabel} onclick={() => connect()}
          disabled={!ready || !!busy || (!active && (!data.servers.length || !status.service_ready || serviceOutdated))}>
          <Icon name="power" size={16}/>{actionLabel}
        </button>
      </div>
    </div>
  </header>
  <main>
    <div class="content">
      {#if notice}<div class="notice" class:error={noticeError} role={noticeError ? 'alert' : 'status'}><span>{notice}</span><button class="icon-button" aria-label="Закрыть" onclick={() => notice = ''}><Icon name="close" size={15}/></button></div>{/if}
      {#if status.error && status.error !== notice}<div class="notice error" role="status">{status.error}</div>{/if}
      {#if ready && !status.service_ready}<div class="service-row"><span>Служба не установлена или остановлена</span><button disabled={!!busy} onclick={() => perform('install', async () => { await invoke('install_service'); message('Ожидание службы'); })}>Установить службу</button></div>{/if}
      {#if serviceOutdated}<div class="service-row"><span>Служба требует обновления</span><button disabled={!!busy} onclick={() => perform('install', async () => { await invoke('install_service'); message('Обновление службы'); })}>Обновить службу</button></div>{/if}
      <div class="page-title"><h1>{pages.find(p => p.id === page)?.name}</h1>{#if page === 'servers'}<span class="count">{visible.length}</span>{/if}
        <div class="title-actions">
          {#if page === 'servers'}<button disabled={!data.subscriptions.length || !!busy || data.testing || !!refreshProgress} onclick={refreshAndCheck}><Icon name="refresh" size={16}/>{refreshProgress || 'Обновить и проверить'}</button>{/if}
          {#if page === 'subscriptions'}<button class="primary" disabled={!!busy} onclick={() => open('subscription')}><Icon name="plus" size={16}/>Добавить</button>{/if}
          {#if page === 'rules'}
            <button class="primary" disabled={!!busy} onclick={() => open('rule')}><Icon name="plus" size={16}/>Добавить правило</button>
          {/if}
          {#if page === 'logs'}<button onclick={() => perform('logs', async () => { logs = await invoke('get_logs'); })}><Icon name="refresh" size={16}/>Обновить</button>{/if}
        </div>
      </div>
      {#if page === 'servers'}
        <div class="toolbar"><input class="search" aria-label="Поиск серверов" placeholder="Поиск" bind:value={query}/><select aria-label="Подписка" bind:value={filter}><option value="">Все подписки</option>{#each data.subscriptions as sub}<option value={sub.id}>{sub.name}</option>{/each}</select><button disabled={!visible.length || data.testing || !!refreshProgress || !!busy} onclick={() => test(visible.map(s => s.id))}><Icon name="test" size={16}/>{data.testing ? 'Проверка…' : 'Проверить'}</button></div>
        {#if !data.servers.length}<div class="empty"><button onclick={() => open('subscription')}><Icon name="plus" size={16}/>Добавить подписку</button></div>{:else}
        <div class="table-wrap"><table><thead><tr><th>Сервер</th><th>Протокол</th><th class="numeric" aria-sort={sortBy === 'latency' ? (sortDirection === 'asc' ? 'ascending' : 'descending') : 'none'}><button class="sort-button" class:active={sortBy === 'latency'} onclick={() => sortServers('latency')}>Задержка{#if sortBy === 'latency'} <span aria-hidden="true">{sortDirection === 'asc' ? '↑' : '↓'}</span>{/if}</button></th><th class="numeric" aria-sort={sortBy === 'speed' ? (sortDirection === 'asc' ? 'ascending' : 'descending') : 'none'}><button class="sort-button" class:active={sortBy === 'speed'} onclick={() => sortServers('speed')}>Мбит/с{#if sortBy === 'speed'} <span aria-hidden="true">{sortDirection === 'asc' ? '↑' : '↓'}</span>{/if}</button></th><th></th></tr></thead><tbody>
          <tr class="auto-option" class:selected={data.settings.selected === 'auto'}>
            <td><button class="server-name" aria-pressed={data.settings.selected === 'auto'} onclick={() => choose('auto')} disabled={!ready || !!busy}><span class="auto-mark" aria-hidden="true"><Icon name="servers" size={14}/></span><span class="auto-label"><span>Автовыбор</span><small>По результатам проверок</small></span>{#if portraitRow === 'auto'}{@render portrait()}{:else if data.settings.selected === 'auto'}<Icon name="check" size={14}/>{/if}</button></td>
            <td><span class="protocol">Автоматически</span></td><td class="numeric">—</td><td class="numeric">—</td><td></td>
          </tr>
          {#if data.settings.selected === 'auto'}
            <tr class="selected actions"><td colspan="5"><div class="row-actions">
              <button class="primary" disabled={!!busy || !status.service_ready || serviceOutdated || (active && !data.pending)} onclick={() => connect(true)}><Icon name="power" size={14}/>Подключить</button>
              <button disabled={data.testing || !!refreshProgress || !!busy} onclick={() => test(data.servers.map(s => s.id))}><Icon name="test" size={14}/>Проверить</button>
            </div></td></tr>
          {/if}
          {#each sortedVisible as server}<tr class:selected={data.settings.selected === server.id}>
            <td><button class="server-name" aria-pressed={data.settings.selected === server.id} onclick={() => choose(server.id)} disabled={!ready || !!busy}><span class="dot" class:online={server.available === true} class:offline={server.available === false}></span><span>{server.name}</span>{#if portraitRow === server.id}{@render portrait()}{/if}</button></td>
            <td><span class="protocol">{server.protocol === 'vless' ? 'VLESS' : 'HY2'}</span></td><td class="numeric" title={server.last_error || ''}>{server.latency_ms !== null ? `${server.latency_ms} мс` : server.available === false ? 'Недоступен' : server.last_error ? 'Ошибка запуска' : '—'}</td><td class="numeric">{server.speed_mbps?.toFixed(1) || '—'}</td>
            <td><div class="row-actions"><button class="icon-button" aria-label={`Проверить ${server.name}`} title="Проверить" disabled={data.testing || !!refreshProgress || !!busy} onclick={() => test([server.id])}><Icon name="test" size={16}/></button><button class="icon-button" aria-label={`Измерить скорость ${server.name}, загрузка 10 МБ`} title="Скорость · 10 МБ" disabled={data.testing || !!refreshProgress || !!busy} onclick={() => test([server.id], true)}><Icon name="speed" size={16}/></button></div></td>
          </tr>
          {#if data.settings.selected === server.id}
            <tr class="selected actions"><td colspan="5"><div class="row-actions">
              <button class="primary" disabled={!!busy || !status.service_ready || serviceOutdated || (active && !data.pending)} onclick={() => connect(true)}><Icon name="power" size={14}/>Подключить</button>
              <button disabled={data.testing || !!refreshProgress || !!busy} onclick={() => test([server.id])}><Icon name="test" size={14}/>Проверить</button>
            </div></td></tr>
          {/if}{/each}
        </tbody></table></div>{/if}
      {:else if page === 'subscriptions'}
        <div class="subscription-list">{#each data.subscriptions as sub}<div class="subscription-row"><div><strong>{sub.name}</strong><div class="metadata">{sub.count} серверов <span>·</span> {date(sub.updated_at)}</div>{#if sub.import.skipped}<details class="import-details"><summary>Пропущено: {sub.import.skipped}</summary>{#each Object.entries(sub.import.reasons) as [reason, count]}<div>{reason}: {count}</div>{/each}</details>{/if}</div><div class="row-actions"><button class="icon-button" title="Обновить" aria-label={`Обновить ${sub.name}`} disabled={!!busy || !!refreshProgress} onclick={() => update(sub.id)}><Icon name="refresh"/></button><button class="icon-button" title="Переименовать" aria-label={`Переименовать ${sub.name}`} disabled={!!busy} onclick={() => open('rename', sub.id, sub.name)}><Icon name="edit"/></button><button class="icon-button danger" title="Удалить" aria-label={`Удалить ${sub.name}`} disabled={!!busy || !!refreshProgress} onclick={() => open('delete-subscription', sub.id, sub.name)}><Icon name="trash"/></button></div></div>{/each}</div>
      {:else if page === 'rules'}
        <div class="mode-row"><span>По умолчанию</span><select aria-label="Маршрутизация по умолчанию" bind:value={mode} disabled={!!busy}><option value="all">Через VPN</option><option value="selected">Напрямую</option></select></div>
        <div class="rule-list">{#each draft as rule, i}<div class="rule-row"><span class="rule-index" title="Первое совпадение определяет маршрут">{i + 1}</span>
          {#if rule.kind === 'process'}
            <div class="rule-main"><span class="rule-value" title={rule.value}>{appName(rule.value)}</span></div>
            <select aria-label={'Маршрут для ' + rule.value} value={rule.action} disabled={!!busy}
              onchange={event => {
                const action = event.currentTarget.value;
                changeRules(draft.map(r => r.id === rule.id ? { ...r, action } : r));
              }}>
              <option value="proxy">Через VPN</option><option value="direct">Напрямую</option><option value="block">Блокировать</option>
            </select>
          {:else}
            <div class="rule-main"><span class="rule-value" title={rule.value}>{rule.value}</span></div>
            <span class="rule-action" class:blocked={rule.action === 'block'}>{rule.action === 'direct' ? 'Напрямую' : rule.action === 'proxy' ? 'Через VPN' : 'Блокировать'}</span>
          {/if}
          <div class="row-actions"><button class="icon-button" aria-label="Выше" disabled={i === 0 || !!busy} onclick={() => moveRule(i, -1)}><Icon name="up" size={15}/></button><button class="icon-button" aria-label="Ниже" disabled={i === draft.length - 1 || !!busy} onclick={() => moveRule(i, 1)}><Icon name="down" size={15}/></button><button class="icon-button" aria-label="Изменить правило" disabled={!!busy} onclick={() => open('rule', rule.id)}><Icon name="edit" size={15}/></button><button class="icon-button danger" aria-label="Удалить правило" disabled={!!busy} onclick={() => changeRules(draft.filter(r => r.id !== rule.id))}><Icon name="trash" size={15}/></button></div></div>{/each}</div>
      {:else if page === 'settings'}
        <form id="settings" class="settings" onsubmit={event => { event.preventDefault(); void saveChanges(); }}>
          <label class="setting-row"><span>Обновлять подписки и проверять серверы через VPN</span><input type="checkbox" class="switch" bind:checked={settings.checks_via_vpn} onchange={() => settingsDirty = true}/></label>
          <label class="setting-row"><span>Только IPv4 в ответах DNS</span><input type="checkbox" class="switch" bind:checked={settings.dns_ipv4_only} onchange={() => settingsDirty = true}/></label>
          <label class="setting-row"><span>Запускать с Windows</span><input type="checkbox" class="switch" bind:checked={settings.auto_start} onchange={() => settingsDirty = true}/></label>
          <label class="setting-row"><span>Подключаться при запуске</span><input type="checkbox" class="switch" bind:checked={settings.auto_connect} onchange={() => settingsDirty = true}/></label>
          <label class="setting-row"><span>Обновление подписок, ч</span><input type="number" min="1" max="168" required bind:value={settings.refresh_hours} oninput={() => settingsDirty = true}/></label>
          <div class="setting-row"><span>При потере VPN</span><span class="muted">Восстанавливать подключение</span></div>
          <div class="setting-row"><span>При остановке VPN</span><span class="muted">Прямой интернет</span></div>
        </form>
      {:else if page === 'logs'}
        <div class="log-list">{#each [...logs].reverse() as entry}<div class="log-row"><time>{date(entry[0])}</time><span>{entry[1]}</span></div>{/each}</div>
      {/if}
      {#if (page === 'rules' && dirty) || (page === 'settings' && settingsDirty)}
        <div class="save-bar">
          {#if active && (page === 'rules' || connectionSettingsChanged)}<span>После сохранения VPN переподключится.</span>{/if}
          <button disabled={!!busy} onclick={() => { if (page === 'rules') { draft = data.rules; mode = data.settings.route_mode; } else { settings = { ...data.settings }; settingsDirty = false; } }}>Отмена</button>
          {#if page === 'settings'}<button class="primary" form="settings" disabled={!!busy}>Сохранить</button>
          {:else}<button class="primary" disabled={!!busy} onclick={saveChanges}>Сохранить</button>{/if}
        </div>
      {:else if active && data.pending}
        <div class="save-bar"><span>VPN переподключится.</span><button class="primary" disabled={!!busy} onclick={() => connect(true)}>Применить</button></div>
      {/if}
    </div>
  </main>
</div>
<dialog bind:this={modal} onclose={() => modalKind = ''}>
  <form onsubmit={submitModal}>
    <div class="dialog-title"><h2>{modalKind === 'subscription' ? 'Добавить подписку' : modalKind === 'rename' ? 'Переименовать' : modalKind === 'delete-subscription' ? 'Удалить подписку?' : modalId ? 'Изменить правило' : 'Добавить правило'}</h2><button type="button" class="icon-button" aria-label="Закрыть" disabled={!!busy} onclick={() => modal.close()}><Icon name="close"/></button></div>
    {#if modalKind === 'subscription' || modalKind === 'rename'}<label>Название<input bind:value={modalName} maxlength="120" required autofocus/></label>{/if}
    {#if modalKind === 'subscription'}<label>URL<input type="url" bind:value={modalUrl} required autocomplete="off" spellcheck="false"/></label>{/if}
    {#if modalKind === 'delete-subscription'}<p class="delete-name">{modalName}</p>{/if}
    {#if modalKind === 'rule'}
      <div class="rule-types" role="group" aria-label="Тип правила">
        {#each [['domain', 'Домен'], ['ip', 'IP / подсеть'], ['process', 'Приложение']] as [kind, label]}
          <button type="button" aria-pressed={ruleKind === kind} onclick={() => { ruleKind = kind; resetAnalysis(); }}>{label}</button>
        {/each}
      </div>
      {#if ruleKind === 'domain' && !modalId}
        <label>Домены или ссылки
          <textarea bind:value={domainInput} oninput={resetAnalysis} rows="5" required autocomplete="off" spellcheck="false" placeholder={'example.com\nhttps://news.example.org/article'}></textarea>
        </label>
        {#if ruleAction === 'direct' && domainInput.trim() && !/\s/.test(domainInput.trim())}
          <div class="page-analysis">
            <div class="analysis-actions">
              <button type="button" disabled={analyzing} onclick={() => analyze()}>{analyzing ? 'Анализ…' : 'Анализ страницы'}</button>
              <button type="button" disabled={analyzing} onclick={() => harInput.click()}>Открыть HAR</button>
              <input hidden type="file" accept=".har,.json" bind:this={harInput} onchange={() => {
                const file = harInput.files?.[0];
                harInput.value = '';
                if (file) void analyze(file);
              }}/>
            </div>
            <p>Анализ загрузит HTML без входа и запуска скриптов. Для запросов JavaScript откройте HAR одной страницы из вкладки «Сеть» браузера.</p>
            {#if analysisNote}
              <p role="status">{analysisNote}</p>
              {#if suggestions.length}
                <p>Выбранные домены и их поддомены пойдут напрямую для всех сайтов. Фильтр исключает часть счётчиков и сервисов проверки IP, но может пропустить проверки VPN.</p>
                <label><input type="checkbox" checked={selectedDomains.length === suggestions.length}
                  onchange={event => selectedDomains = event.currentTarget.checked ? [...suggestions] : []}/>Выбрать все ({selectedDomains.length})</label>
                <div class="analysis-list">
                  {#each suggestions as host}
                    <label><input type="checkbox" value={host} bind:group={selectedDomains}/>{host}</label>
                  {/each}
                </div>
              {/if}
            {/if}
          </div>
        {/if}
      {:else if ruleKind === 'process'}
        <div class="app-source">
          <label for={pickFile ? 'app-path' : 'running-apps'}>{pickFile ? 'Файл .exe' : 'Открытые приложения'}</label>
          <button type="button" onclick={() => { pickFile = !pickFile; ruleError = ''; }}>
            {pickFile ? 'Выбрать из списка' : 'Указать файл'}
          </button>
        </div>
        {#if pickFile}
          <div class="app-picker">
            <input id="app-path" bind:value={appPath} title={appPath} oninput={() => ruleError = ''} required autocomplete="off" spellcheck="false" placeholder="Путь к .exe"/>
            <button type="button" onclick={chooseApplication}>Обзор…</button>
          </div>
        {:else}
          <div class="app-picker">
            <select id="running-apps" required disabled={loadingApps || !runningApps.length} title={appPath}
              value={selectedApp?.path ?? ''}
              onchange={event => { appPath = event.currentTarget.value; ruleError = ''; }}>
              <option value="" disabled>{loadingApps ? 'Загрузка…' : runningApps.length ? 'Выберите приложение' : 'Нет открытых приложений'}</option>
              {#each runningApps as app}
                <option value={app.path} title={app.path}>{app.name}{runningApps.some(other => other.name === app.name && other.path !== app.path) ? ' · ' + app.path : ''}</option>
              {/each}
            </select>
            <button type="button" disabled={loadingApps} aria-label="Обновить список" title="Обновить список" onclick={loadApplications}><Icon name="refresh" size={16}/></button>
          </div>
          {#if appsError}<p role="alert">{appsError}</p>{/if}
        {/if}
      {:else}
        <label>{ruleKind === 'domain' ? 'Домен' : 'IP / подсеть'}<input bind:value={modalValue} placeholder={ruleKind === 'domain' ? 'Домен или ссылка' : ''} oninput={() => ruleError = ''} onblur={() => { if (ruleKind === 'domain') modalValue = domain(modalValue) || modalValue; }} required autocomplete="off" spellcheck="false"/></label>
      {/if}
      <label>Действие<select bind:value={ruleAction} onchange={resetAnalysis}><option value="direct">Напрямую</option><option value="proxy">Через VPN</option><option value="block">Блокировать</option></select></label>{/if}
    {#if ruleError}<p role="alert">{ruleError}</p>{/if}
    <div class="dialog-footer"><button type="button" disabled={!!busy} onclick={() => modal.close()}>Отмена</button><button class:destructive={modalKind === 'delete-subscription'} class="primary" type="submit" disabled={!!busy || missingApp}>{busy === 'modal' ? 'Сохранение…' : modalKind === 'delete-subscription' ? 'Удалить' : modalKind === 'rule' ? 'Готово' : 'Сохранить'}</button></div>
  </form>
</dialog>
