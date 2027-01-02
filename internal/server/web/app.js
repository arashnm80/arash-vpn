'use strict'

// ---- helpers ----
const $ = s => document.querySelector(s)

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag)
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === false) continue
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v)
    else if (k in el && k !== 'list' && k !== 'form') el[k] = v
    else el.setAttribute(k, v === true ? '' : v)
  }
  el.append(...children.flat().filter(c => c !== null && c !== undefined && c !== false))
  return el
}

// The key arrives after # so that it never appears in a request line.
const key = location.hash.slice(1) || sessionStorage.key0 || ''
sessionStorage.key0 = key
history.replaceState(null, '', location.pathname)

async function api(method, path, body) {
  let res
  try {
    res = await fetch('/api/' + path, {
      method, headers: { 'X-Token': key }, body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new Error('Arash VPN is not running. Start it again, then reopen this window.')
  }
  const data = await res.json()
  if (!res.ok) throw new Error(data.error)
  return data
}

let toastTimer
function toast(text) {
  $('#toast').textContent = text
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { $('#toast').textContent = '' }, 4500)
}

const upperFirst = s => s && s[0].toUpperCase() + s.slice(1)
const newID = () => crypto.randomUUID().slice(0, 13)
const lines = s => s.split(/[\n,;]/).map(x => x.trim()).filter(Boolean)
const fileName = p => p.split(/[\\/]/).pop()

function size(n) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1000 && i < 4) { n /= 1000; i++ }
  return (i && n < 100 ? n.toFixed(1) : Math.round(n)) + ' ' + units[i]
}

const regionNames = new Intl.DisplayNames(['en'], { type: 'region' })
const countries = []
for (let a = 65; a < 91; a++) for (let b = 65; b < 91; b++) {
  const code = String.fromCharCode(a, b)
  const name = regionNames.of(code)
  if (name !== code && !['EU', 'EZ', 'UN', 'QO', 'ZZ', 'XA', 'XB'].includes(code)) countries.push({ code, name })
}
countries.sort((x, y) => x.name.localeCompare(y.name))
const countryName = code => countries.find(c => c.code === code)?.name || code

// ---- state ----
let config, state = {}, autostart = { supported: false, enabled: false }
let tab = 'rules', busy = false
let rates = { up: 0, down: 0, at: 0, u: 0, d: 0 }

async function save(change, message) {
  const next = structuredClone(config)
  change(next)
  config = await api('PUT', 'config', next)
  await refresh()
  render()
  if (message) toast(state.pending ? message + '. Apply to use it now.' : message)
}

function saveOrToast(change, message) {
  save(change, message).catch(e => { toast(upperFirst(e.message)); render() })
}

let version = null // of the app this page came from
async function refresh() {
  try {
    state = await api('GET', 'state')
    version ??= state.update.current
    if (version !== state.update.current) location.reload() // the app was updated under this window
  } catch (e) {
    // During an update the app is away for a moment.
    state = installing ? { status: 'gone', update: { busy: true, progress: 100 } } : { status: 'gone', error: e.message }
  }
  const now = Date.now()
  if (state.status === 'on') {
    const t = (now - rates.at) / 1000
    rates = rates.at && t > 0 && state.upload >= rates.u
      ? { up: (state.upload - rates.u) / t, down: (state.download - rates.d) / t, at: now, u: state.upload, d: state.download }
      : { up: 0, down: 0, at: now, u: state.upload, d: state.download }
  } else rates = { up: 0, down: 0, at: 0, u: 0, d: 0 }
  renderStatus()
}

function targetName(t) {
  if (t.action === 'direct') return 'Direct'
  if (t.action === 'block') return 'Block'
  const p = t.proxyId ? config.proxies.find(p => p.id === t.proxyId) : config.proxies[0]
  return p ? p.name : 'Proxy (none added)'
}

function renderStatus() {
  const on = state.status === 'on', trying = state.status === 'connecting' || state.waiting
  $('#status-title').textContent = {
    on: 'Connected', connecting: 'Connecting', off: state.waiting ? 'Waiting for the proxy' : 'Not connected', gone: 'Not running',
  }[state.status] || ''
  const guard = state.killSwitch || {}
  $('#status-detail').textContent = on
    ? `${size(rates.down)}/s down, ${size(rates.up)}/s up, ${size(state.download + state.upload)} in total`
    : guard.active ? 'Internet traffic is blocked until you connect'
    : trying ? 'Your traffic is not in the tunnel yet' : state.status === 'off' ? 'Apps use your normal internet' : ''
  const power = $('#power')
  power.textContent = on ? 'Disconnect' : trying ? 'Cancel' : 'Connect'
  power.classList.toggle('on', on || trying)
  power.disabled = state.status === 'gone' || (busy && !trying)

  const notices = []
  const u = state.update || {}
  if (u.error) installing = false
  if (u.busy || installing) notices.push(h('div', { className: 'notice' }, h('span', {},
    u.progress < 100 ? `Downloading the update: ${u.progress || 0}%` : 'Installing the update. The app restarts by itself.')))
  else if (u.latest) notices.push(h('div', { className: u.error ? 'notice bad' : 'notice' },
    h('span', {}, u.error ? 'The update failed: ' + u.error : `Version ${u.latest.slice(1)} is available. Updating takes a moment and reconnects.`),
    h('button', { className: 'button', onclick: installUpdate }, u.error ? 'Try again' : 'Update now')))
  if (state.error) notices.push(h('div', { className: 'notice bad' }, h('span', {}, upperFirst(state.error))))
  if (guard.error) notices.push(h('div', { className: 'notice bad' }, h('span', {}, 'Blocking traffic outside the tunnel: ' + guard.error)))
  if (guard.active && !on) notices.push(h('div', { className: 'notice bad' },
    h('span', {}, 'Traffic is blocked while the tunnel is off. That includes apps with a Direct rule, and it stays so after you quit.'),
    h('button', { className: 'button', onclick: allowTraffic }, 'Stop blocking')))
  if (state.pending) notices.push(h('div', { className: 'notice' },
    h('span', {}, 'Your changes are saved but not in use yet. Applying them reconnects, which restarts open downloads and calls.'),
    h('button', { className: 'button', onclick: connect, disabled: busy }, 'Apply changes')))
  if (state.systemProxy) notices.push(h('div', { className: 'notice' }, h('span', {},
    `Windows is also set to use a system proxy (${state.systemProxy}). Apps that follow it skip your rules. In PattN or v2rayN choose “Clear system proxy”, and keep its own TUN mode off.`)))
  const text = notices.map(n => n.textContent).join('|') + busy
  if ($('#notices').dataset.text !== text) {
    $('#notices').dataset.text = text
    $('#notices').replaceChildren(...notices)
  }
}

async function allowTraffic() {
  try {
    await api('POST', 'unblock')
    toast('Traffic is no longer blocked')
  } catch (e) { toast(upperFirst(e.message)) }
  config = await api('GET', 'config')
  await refresh()
  if (tab === 'settings') render()
}

let installing = false
async function installUpdate() {
  installing = true
  state.update = { ...state.update, error: '', busy: true, progress: 0 }
  renderStatus()
  if (live) live()
  try { await api('POST', 'update/install') } catch (e) { installing = false; toast(e.message) }
}

async function checkUpdate() {
  toast('Checking for updates')
  try {
    const u = await api('POST', 'update/check')
    toast(u.latest ? '' : 'You have the latest version') // a new one is offered where it can be installed
  } catch (e) { toast(upperFirst(e.message)) }
  await refresh()
  if (live) live()
}

async function connect() {
  busy = true
  state = { ...state, status: 'connecting', error: '' }
  renderStatus()
  try { await api('POST', 'connect') } catch { /* the reason is part of the state */ }
  busy = false
  await refresh()
}

$('#power').onclick = async () => {
  if (state.status === 'on' || state.status === 'connecting' || state.waiting) {
    try { await api('POST', 'disconnect') } catch (e) { toast(e.message) }
    refresh()
  } else if (!config.proxies.length) {
    show('proxies')
    editProxy()
  } else connect()
}

// ---- tabs ----
const views = { rules: viewRules, connections: viewConnections, statistics: viewStatistics, proxies: viewProxies, shares: viewShares, settings: viewSettings, log: viewLog }
let live = null // refreshes the open tab; null for tabs that do not change by themselves

function show(name) { tab = name; render() }
function render() {
  live = null
  for (const b of document.querySelectorAll('nav button')) b.setAttribute('aria-selected', b.dataset.tab === tab)
  $('#main').replaceChildren(...views[tab]())
  if (live) live()
}
for (const b of document.querySelectorAll('nav button')) b.onclick = () => show(b.dataset.tab)

// ---- rules ----
function describe(r) {
  const where = [...(r.domains || []), ...(r.ips || []), ...(r.countries || []).map(countryName)]
  const list = a => a.length > 4 ? a.slice(0, 4).join(', ') + ` and ${a.length - 4} more` : a.join(', ')
  const parts = []
  if (r.apps) parts.push(list(r.apps.map(a => /[\\/]$/.test(a) ? a : fileName(a))))
  if (where.length) parts.push('to ' + list(where))
  if (r.ports) parts.push('on port ' + list(r.ports))
  if (r.network) parts.push(r.network.toUpperCase() + ' only')
  if (r.directDns) parts.push('with its DNS')
  return parts.join(', ')
}

const SVG = 'http://www.w3.org/2000/svg'
function track(kind, last) {
  const svg = document.createElementNS(SVG, 'svg')
  svg.setAttribute('viewBox', '0 0 84 64')
  svg.setAttribute('preserveAspectRatio', 'none')
  svg.setAttribute('aria-hidden', 'true')
  const path = (cls, d) => {
    const p = document.createElementNS(SVG, 'path')
    p.setAttribute('class', cls)
    p.setAttribute('d', d)
    p.setAttribute('vector-effect', 'non-scaling-stroke')
    svg.append(p)
  }
  if (!last) path('track', 'M20 0V64')
  if (kind) {
    svg.classList.add(kind)
    if (last) path('track', 'M20 0V2')
    path('branch', 'M20 2C20 26 32 32 48 32H74')
  }
  return svg
}

function targetSelect(target, onchange) {
  const value = target.action === 'proxy' ? 'proxy:' + (target.proxyId || '') : target.action
  const options = [
    ...config.proxies.map(p => [`proxy:${p.id}`, p.name]),
    ...(config.proxies.length ? [] : [['proxy:', 'Proxy (none added)']]),
    ['direct', 'Direct'], ['block', 'Block'],
  ]
  const el = h('select', { 'aria-label': 'Everything else goes to', onchange: e => {
    const [action, proxyId] = e.target.value.split(':')
    onchange({ action, proxyId: proxyId || undefined })
  } }, options.map(([v, t]) => h('option', { value: v }, t)))
  el.value = value === 'proxy:' && config.proxies.length ? 'proxy:' + config.proxies[0].id : value
  return el
}

function move(from, to) {
  if (to < 0 || to >= config.rules.length || from === to) return
  saveOrToast(c => c.rules.splice(to, 0, ...c.rules.splice(from, 1)))
}

function viewRules() {
  let dragged = -1
  const rows = config.rules.map((r, i) => {
    const li = h('li', {
      className: r.enabled ? '' : 'off',
      ondragover: e => { if (dragged >= 0) { e.preventDefault(); li.classList.add('over') } },
      ondragleave: () => li.classList.remove('over'),
      ondrop: e => { e.preventDefault(); li.classList.remove('over'); move(dragged, i) },
    },
    h('button', {
      className: 'grip', draggable: true, title: 'Drag, or press the up and down arrow keys, to reorder', 'aria-label': `Move ${r.name}`,
      ondragstart: e => { dragged = i; e.dataTransfer.setDragImage(li, 10, 20) },
      ondragend: () => { dragged = -1 },
      onkeydown: e => {
        const d = { ArrowUp: -1, ArrowDown: 1 }[e.key]
        if (d) { e.preventDefault(); move(i, i + d) }
      },
    }, '⋮⋮'),
    h('input', { type: 'checkbox', className: 'switch', checked: r.enabled, 'aria-label': `Use ${r.name}`,
      onchange: e => saveOrToast(c => { c.rules[i].enabled = e.target.checked }) }),
    h('button', { className: 'body', onclick: () => editRule(i) },
      h('span', { className: 'name' }, r.name), h('span', { className: 'what' }, describe(r))),
    track(r.enabled ? r.action : null),
    h('span', { className: 'action ' + r.action }, targetName(r)))
    return li
  })
  rows.push(h('li', {}, h('span'), h('span'),
    h('div', { className: 'body' }, h('span', { className: 'name' }, 'Everything else'),
      h('span', { className: 'what' }, config.rules.length ? 'Whatever no rule above matched' : 'All apps and sites, until you add a rule')),
    track(config.default.action, true),
    targetSelect(config.default, t => saveOrToast(c => { c.default = t }))))
  return [
    h('div', { className: 'bar' },
      h('p', {}, 'Each connection goes down the list and leaves at the first rule it matches.'),
      h('button', { className: 'button main', onclick: () => editRule() }, 'Add rule')),
    h('ol', { className: 'board' }, rows),
  ]
}

function openDialog(title, body, onsave, extra) {
  const dialog = $('#dialog')
  const error = h('p', { className: 'error', role: 'alert', hidden: true })
  const form = h('form', {
    onsubmit: async e => {
      e.preventDefault()
      error.hidden = true
      try { await onsave(); dialog.close() } catch (err) {
        error.textContent = upperFirst(err.message)
        error.hidden = false
        error.scrollIntoView({ block: 'nearest' })
      }
    },
  }, h('h2', {}, title), body, error,
  h('footer', {}, h('button', { className: 'button main' }, 'Save'),
    h('button', { type: 'button', className: 'button', onclick: () => dialog.close() }, 'Cancel'), h('span', { className: 'gap' }), extra))
  dialog.replaceChildren(form)
  dialog.showModal()
}

const field = (label, control, hint) => h('label', { className: 'field' }, h('b', {}, label), control, hint && h('span', { className: 'hint' }, hint))

function editRule(index, preset) {
  const isNew = index === undefined
  const r = isNew ? { id: newID(), enabled: true, name: '', action: 'proxy', ...preset } : structuredClone(config.rules[index])
  const name = h('input', { value: r.name, placeholder: 'For example: Browsers' })
  const area = (values, placeholder) => h('textarea', { value: (values || []).join('\n'), placeholder, spellcheck: false })
  const apps = area(r.apps, 'firefox.exe\nzen.exe')
  const domains = area(r.domains, 'example.com\ngeosite:category-ir')
  const ips = area(r.ips, '10.0.0.0/8\n1.1.1.1-1.1.1.9')
  const ports = h('input', { value: (r.ports || []).join(', '), placeholder: 'Any. For example: 443, 8000-9000' })
  const network = h('select', {}, [['', 'TCP and UDP'], ['tcp', 'TCP only'], ['udp', 'UDP only']].map(([v, t]) => h('option', { value: v }, t)))
  network.value = r.network || ''

  const picker = h('div', { className: 'picker', hidden: true })
  const pick = h('button', { type: 'button', className: 'link', onclick: async () => {
    if (!picker.hidden) { picker.hidden = true; return }
    try {
      const list = await api('GET', 'processes')
      picker.replaceChildren(...list.map(p => h('button', { type: 'button', onclick: () => {
        apps.value = [...new Set([...lines(apps.value), p.name])].join('\n')
        syncDns()
      } }, p.name, h('small', {}, p.path))))
      picker.hidden = false
    } catch (e) { toast(e.message) }
  } }, 'Choose from running apps')

  const chosen = new Set(r.countries || [])
  const chips = h('div', { className: 'chips' })
  const drawChips = () => chips.replaceChildren(...[...chosen].map(c =>
    h('button', { type: 'button', 'aria-label': `Remove ${countryName(c)}`, onclick: () => { chosen.delete(c); drawChips() } }, countryName(c) + ' ×')))
  drawChips()
  const country = h('select', { 'aria-label': 'Add a country', onchange: e => { chosen.add(e.target.value); e.target.value = ''; drawChips() } },
    h('option', { value: '' }, 'Add a country'), countries.map(c => h('option', { value: c.code }, c.name)))

  const proxies = h('select', { 'aria-label': 'Proxy to use' }, config.proxies.map(p => h('option', { value: p.id }, p.name)))
  if (r.proxyId) proxies.value = r.proxyId
  const directDns = h('input', { type: 'checkbox', className: 'switch', checked: !!r.directDns, 'aria-label': 'Send this app’s DNS directly' })
  const dnsRow = h('div', { className: 'set' }, h('div', {}, h('b', {}, 'Send this app’s DNS directly'),
    h('span', { className: 'hint' }, 'For DNS tunnel apps. Your internet provider can see these DNS queries.')), directDns)
  const syncDns = () => { dnsRow.hidden = r.action !== 'direct' || !lines(apps.value).length }
  apps.addEventListener('input', syncDns)
  syncDns()
  const syncProxy = () => { proxies.hidden = r.action !== 'proxy' || config.proxies.length < 2 }
  const choice = h('div', { className: 'choice', role: 'radiogroup', 'aria-label': 'What to do' },
    [['proxy', 'Use proxy'], ['direct', 'Go direct'], ['block', 'Block']].map(([v, t]) => h('label', { className: v },
      h('input', { type: 'radio', name: 'action', value: v, checked: r.action === v, onchange: () => { r.action = v; syncProxy(); syncDns() } }), t)))
  syncProxy()

  openDialog(isNew ? 'Add rule' : 'Edit rule', [
    field('Name', name),
    h('div', { className: 'field' }, h('b', {}, 'What to do'), choice, h('div', { style: 'margin-top:8px' }, proxies)),
    h('div', { className: 'field' }, h('label', {}, h('b', {}, 'Apps'), apps), pick, picker,
      h('span', { className: 'hint' }, 'One per line: a file name, a full path, or a folder ending in \\. You can use * as a wildcard. Empty means any app.')),
    dnsRow,
    h('div', { className: 'two' },
      field('Domains', domains, 'Subdomains are included. Use = for an exact name, * as a wildcard, geosite:name for a ready-made list.'),
      field('IP addresses', ips, 'Single addresses, CIDR blocks or ranges.')),
    h('div', { className: 'field' }, h('b', {}, 'Countries'), chips, country,
      h('span', { className: 'hint' }, 'Where the server is. If you fill in domains, addresses and countries, matching any one of them is enough.')),
    h('div', { className: 'two' }, field('Ports', ports), field('Protocol', network)),
  ], () => {
    const rule = {
      ...r, name: name.value, apps: lines(apps.value), domains: lines(domains.value), ips: lines(ips.value),
      countries: [...chosen], ports: lines(ports.value), network: network.value,
      directDns: (!dnsRow.hidden && directDns.checked) || undefined,
      proxyId: r.action === 'proxy' && config.proxies.length > 1 ? proxies.value : undefined,
    }
    return save(c => { if (isNew) c.rules.push(rule); else c.rules[index] = rule }, 'Rule saved')
  }, !isNew && h('button', { type: 'button', className: 'button danger', onclick: () => {
    $('#dialog').close()
    saveOrToast(c => c.rules.splice(index, 1), 'Rule deleted')
  } }, 'Delete rule'))
}

// ---- connections ----
// A table with headings that sort. columns: [key, title, numeric]
function sortHead(columns, sort, redraw) {
  return h('tr', {}, columns.map(([key, title, num]) => {
    const active = sort.by === key
    const th = h('th', { className: num ? 'num' : '' }, title && h('button', { onclick: () => {
      sort.down = active ? !sort.down : !!num // the biggest numbers first, names from A
      sort.by = key
      redraw()
    } }, title + (active ? (sort.down ? ' ↓' : ' ↑') : '')))
    if (active) th.setAttribute('aria-sort', sort.down ? 'descending' : 'ascending')
    return th
  }))
}

function sorted(list, by, down) {
  const compare = (a, b) => typeof a === 'number' ? a - b : String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' })
  return [...list].sort((a, b) => compare(a[by], b[by]) * (down ? -1 : 1))
}

const duration = ms => {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min`
}
const appName = path => path ? fileName(path) : 'Unknown'

const connectionColumns = [
  ['name', 'App'], ['to', 'Destination'], ['rule', 'Rule'], ['via', 'Route'],
  ['start', 'Started', true], ['download', 'Down', true], ['upload', 'Up', true], ['', ''],
]
let showClosed = true, filterText = '', groupBy = ''
const connectionSort = { by: 'start', down: true }, openGroups = new Set()

function viewConnections() {
  const body = h('tbody'), head = h('thead'), summary = h('p', { className: 'hint' })
  const empty = h('div', { className: 'empty' })
  const table = h('div', { className: 'scroll' }, h('table', {}, head, body))
  let all = []
  const row = c => h('tr', { className: c.closed ? 'closed' : '' },
    h('td', { title: c.app }, c.name),
    h('td', {}, c.to, h('small', {}, c.network.toUpperCase() + (c.host ? ' ' + c.dest : ''))),
    h('td', {}, c.rule),
    h('td', { className: c.closed ? '' : c.action }, c.via),
    h('td', { className: 'num', title: new Date(c.start).toLocaleString() }, duration(Date.now() - c.start) + ' ago'),
    h('td', { className: 'num' }, size(c.download)), h('td', { className: 'num' }, size(c.upload)),
    h('td', {}, c.app && h('button', { className: 'link', onclick: () => editRule(undefined, { name: c.name, apps: [c.name] }) }, 'Add rule')))
  const draw = () => {
    head.replaceChildren(sortHead(connectionColumns, connectionSort, draw))
    const q = filterText.toLowerCase()
    const list = sorted(all.filter(c => (showClosed || !c.closed) && (!q || [c.app, c.host, c.dest, c.rule, c.via, c.network].join(' ').toLowerCase().includes(q))),
      connectionSort.by, connectionSort.down)
    table.hidden = !list.length
    empty.hidden = !!list.length
    empty.textContent = state.status === 'on' ? 'No connections match.' : 'Connect to see which app goes where. Blocked connections are not listed here.'
    const sum = (l, k) => l.reduce((n, c) => n + c[k], 0)
    summary.textContent = list.length ? `${list.length} connections, ${size(sum(list, 'download'))} down, ${size(sum(list, 'upload'))} up` : ''
    if (!groupBy) return body.replaceChildren(...list.slice(0, 300).map(row))
    const groups = new Map()
    for (const c of list) {
      const key = String(c[groupBy])
      if (!groups.has(key)) groups.set(key, { key, items: [], action: c.action })
      groups.get(key).items.push(c)
    }
    const totals = [...groups.values()].map(g => ({ ...g, download: sum(g.items, 'download'), upload: sum(g.items, 'upload'), start: Math.max(...g.items.map(c => c.start)) }))
    // Groups follow the chosen column where it has a total, and their name otherwise.
    const by = ['download', 'upload', 'start'].includes(connectionSort.by) ? connectionSort.by : 'key'
    body.replaceChildren(...sorted(totals, by, connectionSort.down).slice(0, 300).flatMap(g => {
      const open = openGroups.has(g.key)
      const line = h('tr', { className: 'group' },
        h('td', { colSpan: 4 }, h('button', { onclick: () => { open ? openGroups.delete(g.key) : openGroups.add(g.key); draw() } },
          h('span', { className: groupBy === 'via' ? g.action : '' }, (open ? '▾ ' : '▸ ') + g.key), h('small', {}, `${g.items.length} connections, ${g.items.filter(c => !c.closed).length} open`))),
        h('td', { className: 'num' }, duration(Date.now() - g.start) + ' ago'),
        h('td', { className: 'num' }, size(g.download)), h('td', { className: 'num' }, size(g.upload)), h('td'))
      line.querySelector('button').setAttribute('aria-expanded', open)
      return [line, ...(open ? g.items.slice(0, 100).map(row) : [])]
    }))
  }
  live = async () => {
    try { all = await api('GET', 'connections') } catch { return }
    all = all.map(c => ({ ...c, name: appName(c.app), to: c.host || c.dest }))
    if (table.contains(document.activeElement) && document.activeElement.matches(':focus-visible')) return // do not pull a button away from the keyboard
    draw()
  }
  const group = h('select', { 'aria-label': 'Group by', style: 'width:auto', onchange: e => { groupBy = e.target.value; openGroups.clear(); draw() } },
    [['', 'Not grouped'], ['name', 'Group by app'], ['to', 'Group by destination'], ['rule', 'Group by rule'], ['via', 'Group by route'], ['network', 'Group by protocol']]
      .map(([v, t]) => h('option', { value: v }, t)))
  group.value = groupBy
  return [
    h('div', { className: 'bar' },
      h('input', { type: 'search', placeholder: 'Filter by app, site or rule', 'aria-label': 'Filter connections', value: filterText, style: 'max-width:300px',
        oninput: e => { filterText = e.target.value; draw() } }), group,
      h('label', {}, h('input', { type: 'checkbox', checked: showClosed, onchange: e => { showClosed = e.target.checked; draw() } }), ' Show closed connections'),
      summary),
    table, empty,
  ]
}

// ---- statistics ----
const statColumns = { app: 'App', site: 'Site', rule: 'Rule', route: 'Route', day: 'Day' }
let statDays = 1, statBy = 'app', statOnly = {}
const statSort = { by: 'total', down: true }

function viewStatistics() {
  const box = h('div')
  let list = []
  const label = (column, name) => column === 'app' ? appName(name) : column === 'day' ? new Date(name + 'T12:00').toLocaleDateString() : name
  const load = async () => {
    const q = new URLSearchParams({ days: statDays, by: statBy, ...statOnly })
    try { list = await api('GET', 'statistics?' + q) } catch (e) { toast(upperFirst(e.message)); return }
    list = list.map(t => ({ ...t, total: t.upload + t.download }))
    draw()
  }
  const pick = (options, value, name, onchange) => {
    const el = h('select', { 'aria-label': name, style: 'width:auto', onchange: e => onchange(e.target.value) }, options.map(([v, t]) => h('option', { value: v }, t)))
    el.value = value
    return el
  }
  const draw = () => {
    const free = Object.keys(statColumns).filter(c => !(c in statOnly))
    const all = list.reduce((n, t) => n + t.total, 0)
    box.replaceChildren(
      h('div', { className: 'bar' },
        h('div', { className: 'choice', style: 'align-items:center' },
          pick([[1, 'Today'], [7, 'Last 7 days'], [30, 'Last 30 days'], [90, 'Last 90 days']], statDays, 'Period', v => { statDays = Number(v); load() }),
          pick(free.map(c => [c, 'By ' + statColumns[c].toLowerCase()]), statBy, 'Group by', v => { statBy = v; load() }),
          h('div', { className: 'chips' }, Object.entries(statOnly).map(([c, v]) => h('button', { 'aria-label': `Remove the filter ${statColumns[c]} ${label(c, v)}`,
            onclick: () => { delete statOnly[c]; statBy = c; load() } }, `${statColumns[c]}: ${label(c, v)} ×`)))),
        h('p', { className: 'hint' }, `${size(all)} in total`)),
      list.length ? h('div', { className: 'scroll' }, h('table', {},
        h('thead', {}, sortHead([['name', statColumns[statBy]], ['download', 'Down', true], ['upload', 'Up', true], ['total', 'Total', true], ['count', 'Connections', true]], statSort, draw)),
        h('tbody', {}, sorted(list, statSort.by, statSort.down).slice(0, 500).map(t => h('tr', {},
          h('td', { title: t.name }, free.length > 1 ? h('button', { className: 'link ' + (t.action || ''), onclick: () => {
            statOnly = { ...statOnly, [statBy]: t.name }
            const rest = free.filter(c => c !== statBy)
            statBy = rest.includes('site') ? 'site' : rest.includes('app') ? 'app' : rest[0]
            load()
          } }, label(statBy, t.name)) : label(statBy, t.name)),
          h('td', { className: 'num' }, size(t.download)), h('td', { className: 'num' }, size(t.upload)),
          h('td', { className: 'num' }, size(t.total) + (all ? ` (${Math.round(t.total / all * 100)}%)` : '')),
          h('td', { className: 'num' }, t.count.toLocaleString())))))) :
        h('div', { className: 'empty' }, config.settings.statistics ? 'Nothing was counted in this period.' : 'Statistics are turned off in the settings.'),
      h('p', { className: 'hint', style: 'margin-top:12px' }, 'Choose a name to see its details. The numbers stay on this computer. Shares and the direct proxy are not counted.'))
  }
  load()
  return [box]
}

// ---- proxies ----
const udpModes = [
  ['socks5', 'Through the proxy (standard SOCKS5)'], ['block', 'Block, so apps fall back to TCP'],
  ['uot', 'Inside TCP (needs a sing-box server)'], ['direct', 'Direct, outside the proxy (shows your real IP)'],
]

function testReport(p, box) {
  box.replaceChildren(h('p', { className: 'hint' }, 'Testing TCP and UDP'))
  api('POST', 'test', p).then(r => box.replaceChildren(
    h('p', { className: r.tcp ? 'direct' : 'block' }, r.tcp
      ? `TCP works. ${r.latency} ms to load a page${r.ip ? `, exit address ${r.ip}` : ''}${r.country ? ` in ${countryName(r.country)}` : ''}.`
      : `TCP failed: ${r.tcpError}`),
    h('p', { className: r.udp ? 'direct' : 'block' }, r.udp
      ? 'UDP works. Calls, games and QUIC can use this proxy.'
      : `UDP failed: ${r.udpError}. Turn on UDP in the proxy program, or set UDP to “Block” here so that calls fall back to TCP.`)),
  e => box.replaceChildren(h('p', { className: 'block' }, upperFirst(e.message))))
}

function viewProxies() {
  const add = h('button', { className: 'button main', onclick: () => editProxy() }, 'Add proxy')
  if (!config.proxies.length) return [h('div', { className: 'empty' },
    h('p', { style: 'margin-bottom:14px' }, 'Add the SOCKS5 proxy your traffic should use. PattN and v2rayN offer one at 127.0.0.1, port 10808, unless you changed it.'), add)]
  return [h('div', { className: 'bar' }, h('p', {}, 'The first proxy is used where a rule does not name one.'), add),
    ...config.proxies.map((p, i) => {
      const box = h('div', { className: 'result', hidden: true, 'aria-live': 'polite' })
      return h('section', { className: 'sheet' }, h('div', { className: 'row' },
        h('div', {}, h('h3', {}, p.name), h('span', { className: 'hint' }, `${p.host}:${p.port}. UDP: ${udpModes.find(m => m[0] === p.udp)[1].toLowerCase()}`)),
        h('div', { className: 'choice' },
          h('button', { className: 'button', onclick: () => { box.hidden = false; testReport(p, box) } }, 'Test'),
          h('button', { className: 'button', onclick: () => editProxy(i) }, 'Edit'))), box)
    })]
}

function editProxy(index) {
  const isNew = index === undefined
  const p = isNew ? { id: newID(), name: '', host: '127.0.0.1', port: 10808, udp: 'socks5' } : structuredClone(config.proxies[index])
  const name = h('input', { value: p.name, placeholder: 'For example: PattN' })
  const host = h('input', { value: p.host, required: true, spellcheck: false })
  const port = h('input', { type: 'number', min: 1, max: 65535, value: p.port, required: true })
  const user = h('input', { value: p.username || '', autocomplete: 'off', spellcheck: false })
  const pass = h('input', { type: 'password', value: p.password || '', autocomplete: 'new-password' })
  const udp = h('select', {}, udpModes.map(([v, t]) => h('option', { value: v }, t)))
  udp.value = p.udp
  const servers = h('textarea', { value: (p.serverNames || []).join('\n'), placeholder: 'my-server.example.com', spellcheck: false })
  const box = h('div', { 'aria-live': 'polite', style: 'margin-bottom:12px' })
  const current = () => ({ ...p, name: name.value, host: host.value, port: Number(port.value), username: user.value, password: pass.value, udp: udp.value, serverNames: lines(servers.value) })
  openDialog(isNew ? 'Add proxy' : 'Edit proxy', [
    field('Name', name),
    h('div', { className: 'two' }, field('Address', host), field('Port', port), field('Username (optional)', user), field('Password (optional)', pass)),
    field('UDP traffic', udp, 'Video calls and games work best through the proxy. Use the test to see if it can carry UDP.'),
    field('Server names used by the proxy program (optional)', servers,
      'If PattN or a similar program provides this proxy and reaches its server by name, enter that name. It is then looked up outside the tunnel, so the program can always reconnect.'),
    h('button', { type: 'button', className: 'button', style: 'margin-bottom:12px', onclick: () => testReport(current(), box) }, 'Test proxy'), box,
  ], () => save(c => { if (isNew) c.proxies.push(current()); else c.proxies[index] = current() }, 'Proxy saved'),
  !isNew && h('button', { type: 'button', className: 'button danger', onclick: () => {
    if (config.rules.some(r => r.proxyId === p.id) || config.default.proxyId === p.id) return toast('Rules still use this proxy. Change them first.')
    if (config.shares.some(s => s.proxyId === p.id)) return toast('A share still uses this proxy. Change it first.')
    $('#dialog').close()
    saveOrToast(c => c.proxies.splice(index, 1), 'Proxy deleted')
  } }, 'Delete proxy'))
}

// ---- shares ----
const shareStatus = {
  connecting: ['', 'Connecting'], on: ['direct', 'Working'], waiting: ['block', 'Waiting for the proxy'], failed: ['block', 'Trying again'],
}

function statusLine(id, enabled) {
  const line = h('p', { 'aria-live': 'polite' })
  return { line, draw() {
    const s = (state.shares || {})[id]
    const [cls, text] = !enabled || !s ? ['hint', 'Off'] : shareStatus[s.status]
    line.className = cls
    const full = s?.error ? `${text}: ${s.error}` : text
    if (line.textContent !== full) line.textContent = full
  } }
}

// shareHelp says what to check while a share does not work.
function shareHelp(s) {
  const box = h('div', { className: 'help', hidden: true })
  let shown = ''
  return { box, draw() {
    const status = s.enabled ? (state.shares || {})[s.id]?.status : ''
    if (status === shown) return
    shown = status
    box.hidden = status !== 'failed' && status !== 'waiting'
    if (box.hidden) return
    if (status === 'waiting') {
      const p = config.proxies.find(p => p.id === s.proxyId)
      box.replaceChildren(h('b', {}, 'What to check'), h('ul', {}, h('li', {}, `Start the program that provides ${p?.name || 'the proxy'}, and check that it still uses port ${p?.port}. The share then continues by itself.`)))
      return
    }
    const ext = state.os === 'windows' ? '.exe' : ''
    const direct = new Set(config.rules.filter(r => r.enabled && r.action === 'direct' && !r.domains && !r.ips && !r.countries && !r.ports && !r.network).flatMap(r => r.apps || []).map(a => fileName(a).toLowerCase()))
    const missing = ['ssh' + ext, 'sshd' + ext].filter(a => !direct.has(a))
    box.replaceChildren(h('b', {}, 'What to check'), h('ul', {},
      h('li', {}, 'In a terminal, run ', h('code', {}, 'ssh ' + s.server), '. It must log in without asking for anything.'),
      h('li', {}, `Close any SSH tunnel that you started yourself and that uses port ${s.port} on this server.`),
      missing.length > 0 && h('li', {}, `This share goes around the VPN by itself, but SSH in a terminal follows your rules. If that fails while you are connected, let ${missing.join(' and ')} go direct. Tunnels made with ssh -D, -L or -R need this too. `,
        h('button', { className: 'link', onclick: () => saveOrToast(c => c.rules.unshift({ id: newID(), enabled: true, name: 'SSH direct', apps: missing, action: 'direct' }), 'Rule added') }, 'Add this rule'))))
  } }
}

function viewShares() {
  const statuses = []
  const status = (id, enabled) => { const s = statusLine(id, enabled); statuses.push(s); return s.line }
  const help = s => { const x = shareHelp(s); statuses.push(x); return x.box }
  live = () => statuses.forEach(s => s.draw())
  const port = config.settings.directPort
  return [
    h('div', { className: 'bar' },
      h('p', {}, 'A share gives a server one of this computer’s internet connections, as a proxy that only the server itself can use. Shares run while the app is open, whether or not you are connected.'),
      h('button', { className: 'button main', onclick: () => editShare() }, 'Add share')),
    config.shares.map((s, i) => h('section', { className: 'sheet' }, h('div', { className: 'row' },
      h('div', {}, h('h3', {}, s.name),
        h('span', { className: 'hint' }, `127.0.0.1:${s.port} on ${s.server} goes out ${s.exit === 'direct' ? 'direct, without the VPN' : 'through ' + targetName({ action: 'proxy', proxyId: s.proxyId })}`),
        status(s.id, s.enabled)),
      h('div', { className: 'choice', style: 'align-items:center' },
        h('input', { type: 'checkbox', className: 'switch', checked: s.enabled, 'aria-label': `Use ${s.name}`,
          onchange: e => saveOrToast(c => { c.shares[i].enabled = e.target.checked }) }),
        h('button', { className: 'button', onclick: () => editShare(i) }, 'Edit'))), help(s))),
    h('section', { className: 'sheet' }, h('div', { className: 'row' },
      h('div', {}, h('h3', {}, 'Direct proxy on this computer'),
        h('span', { className: 'hint' }, port ? `127.0.0.1:${port} always goes out direct, without the VPN` : 'For an app such as Firefox that should always go out without the VPN'),
        status('local', !!port)),
      h('button', { className: 'button', onclick: editDirectPort }, port ? 'Edit' : 'Set up'))),
  ].flat()
}

function editDirectPort() {
  const port = h('input', { type: 'number', min: 1024, max: 65535, value: config.settings.directPort || '', placeholder: 'For example: 10900' })
  openDialog('Direct proxy on this computer', [
    field('Port', port, 'Leave empty to turn it off. In the app, set the proxy to 127.0.0.1 with this port. It understands both SOCKS5 and HTTP.'),
  ], () => save(c => { c.settings.directPort = Number(port.value) || 0 }, 'Direct proxy saved'))
}

function editShare(index) {
  const isNew = index === undefined
  const s = isNew ? { id: newID(), enabled: true, name: '', server: '', port: '', exit: 'direct' } : structuredClone(config.shares[index])
  const name = h('input', { value: s.name, placeholder: 'For example: Direct internet for my server' })
  const server = h('input', { value: s.server, required: true, spellcheck: false, placeholder: 'my-server or user@203.0.113.7' })
  const port = h('input', { type: 'number', min: 1024, max: 65535, value: s.port, required: true })
  const exit = h('select', {}, h('option', { value: 'direct' }, 'Direct, without the VPN'),
    config.proxies.map(p => h('option', { value: p.id }, `Through ${p.name}`)))
  exit.value = s.exit === 'direct' ? 'direct' : s.proxyId || config.proxies[0].id
  openDialog(isNew ? 'Add share' : 'Edit share', [
    field('Name (optional)', name),
    field('Internet connection to share', exit),
    h('div', { className: 'two' },
      field('Server', server, 'A name from your SSH settings, user@address, or ssh://user@address:port. Keys come from your SSH settings.'),
      field('Port on the server', port, 'Programs on the server use 127.0.0.1 with this port as their proxy.')),
  ], () => {
    const direct = exit.value === 'direct'
    const share = { ...s, name: name.value, server: server.value, port: Number(port.value), exit: direct ? 'direct' : 'proxy', proxyId: direct ? undefined : exit.value }
    return save(c => { if (isNew) c.shares.push(share); else c.shares[index] = share }, 'Share saved')
  }, !isNew && h('button', { type: 'button', className: 'button danger', onclick: () => {
    $('#dialog').close()
    saveOrToast(c => c.shares.splice(index, 1), 'Share deleted')
  } }, 'Delete share'))
}

// ---- settings ----
function viewSettings() {
  const s = config.settings, guard = state.killSwitch || {}
  const set = (title, hint, control) => h('div', { className: 'set' }, h('div', {}, h('b', {}, title), h('span', { className: 'hint' }, hint)), control)
  const toggle = (k, label) => h('input', { type: 'checkbox', className: 'switch', checked: s[k], 'aria-label': label, onchange: e => saveOrToast(c => { c.settings[k] = e.target.checked }) })
  const level = h('select', { 'aria-label': 'Log detail', onchange: e => saveOrToast(c => { c.settings.logLevel = e.target.value }) },
    [['error', 'Errors'], ['warn', 'Errors and warnings'], ['info', 'Every connection'], ['debug', 'Everything']].map(([v, t]) => h('option', { value: v }, t)))
  level.value = s.logLevel
  const check = h('button', { className: 'button' }), found = h('span', {})
  live = () => {
    const u = state.update || {}, busy = u.busy || installing
    found.textContent = busy ? 'The update is being installed.' : u.latest ? `Version ${u.latest.slice(1)} is available. Updating takes a moment and reconnects.` : 'The app can also be updated from here.'
    check.textContent = u.latest || busy ? 'Update now' : 'Check now'
    check.className = u.latest || busy ? 'button main' : 'button'
    check.onclick = u.latest ? installUpdate : checkUpdate
    check.disabled = busy
  }
  live()
  return [h('section', { className: 'sheet' },
    set('Start when I sign in', autostart.supported ? 'Starts in the notification area, without an administrator prompt.' : 'Only available on Windows.', h('input', {
      type: 'checkbox', className: 'switch', checked: autostart.enabled, disabled: !autostart.supported, 'aria-label': 'Start when I sign in',
      onchange: async e => {
        try { autostart = await api('PUT', 'autostart', { enabled: e.target.checked }) } catch (err) { toast(upperFirst(err.message)) }
        render()
      },
    })),
    set('Connect at start', 'Keeps trying until the proxy answers.', toggle('autoConnect', 'Connect at start')),
    set('Block traffic when the VPN is off', guard.supported
      ? 'Nothing leaves outside the tunnel while it reconnects, updates, crashes or is off. This lasts after you quit and after a restart, for apps with a Direct rule too. If your proxy’s server is reached by name, enter that name under Proxies first.'
      : 'Only available on Windows.', h('input', {
      type: 'checkbox', className: 'switch', checked: s.killSwitch, disabled: !guard.supported, 'aria-label': 'Block traffic when the VPN is off',
      onchange: e => save(c => { c.settings.killSwitch = e.target.checked }).catch(err => toast(upperFirst(err.message))).finally(async () => { await refresh(); render() }),
    })),
    set('Keep the local network direct', 'Printers, routers and other devices at home stay reachable.', toggle('bypassLan', 'Keep the local network direct')),
    set('Use IPv6', 'Leave off unless your proxy can reach IPv6 addresses. While off, IPv6 is blocked so that it cannot go around the tunnel.', toggle('ipv6', 'Use IPv6')),
    set('DNS server', 'Looks up names through the proxy. Domains with a Direct rule use your normal DNS.', h('input', {
      value: s.remoteDns, spellcheck: false, 'aria-label': 'DNS server', onchange: e => saveOrToast(c => { c.settings.remoteDns = e.target.value }, 'DNS server saved') })),
    set('Log detail', 'More detail helps to find a problem and costs a little speed.', level),
    set('Check for updates', `This is version ${version.replace(/^v/, '')}. While on, the app looks for a new version once a day.`, toggle('checkUpdate', 'Check for updates')),
    set('GitHub access token', 'Only needed while the app’s GitHub repository is private. Use a fine-grained token that can only read this repository’s contents.', h('input', {
      type: 'password', value: s.updateToken || '', autocomplete: 'off', 'aria-label': 'GitHub access token', onchange: e => saveOrToast(c => { c.settings.updateToken = e.target.value }, 'Token saved') })),
    set('Keep statistics', 'Daily totals per app, site, rule and route for the last 90 days. They are only stored on this computer.', h('div', { className: 'choice', style: 'width:auto;align-items:center' },
      h('button', { className: 'button', onclick: async () => {
        if (!confirm('Delete all statistics?')) return
        try { await api('DELETE', 'statistics'); toast('Statistics deleted') } catch (e) { toast(upperFirst(e.message)) }
      } }, 'Delete'), toggle('statistics', 'Keep statistics'))),
    set('Look for a new version now', found, check),
    set('Quit', guard.active ? 'Disconnects and closes the app. Traffic stays blocked.' : 'Disconnects and closes the app.', h('button', { className: 'button danger', onclick: async () => {
      if (guard.active && !confirm('Traffic stays blocked after you quit, until Arash VPN connects again. To use the internet without it, press Cancel and turn off “Block traffic when the VPN is off” first.')) return
      await api('POST', 'quit').catch(() => {}); refresh() } }, 'Quit Arash VPN')))]
}

// ---- log ----
function viewLog() {
  let next = 0
  const box = h('div', { className: 'log', tabIndex: 0, 'aria-label': 'Log' })
  live = async () => {
    let list
    try { list = await api('GET', 'logs?since=' + next) } catch { return }
    if (!list.length) return
    const atEnd = box.scrollHeight - box.scrollTop - box.clientHeight < 40
    next = list.at(-1).seq + 1
    box.append(...list.map(l => h('div', { className: l.level }, new Date(l.time).toLocaleTimeString() + '  ' + l.text)))
    while (box.childElementCount > 1000) box.firstChild.remove()
    if (atEnd) box.scrollTop = box.scrollHeight
  }
  return [h('div', { className: 'bar' }, h('p', {}, 'Warnings and errors since the app started.'),
    h('button', { className: 'button', onclick: () => navigator.clipboard.writeText(box.innerText).then(() => toast('Log copied')) }, 'Copy log')), box]
}

// ---- start ----
async function start() {
  try {
    [config, autostart] = await Promise.all([api('GET', 'config'), api('GET', 'autostart')])
  } catch (e) {
    $('#status-title').textContent = 'Not available'
    $('#status-detail').textContent = upperFirst(e.message)
    return
  }
  if (!config.proxies.length) tab = 'proxies'
  await refresh()
  render()
  setInterval(async () => {
    if (document.hidden || busy) return // a hidden window costs nothing
    await refresh()
    if (live) live()
  }, 1500)
}
start()
