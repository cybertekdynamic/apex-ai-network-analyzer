const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const template = readFileSync(path.join(__dirname, '..', 'templates', 'index.html'), 'utf8');
const markup = template.split('<script nonce=')[0];
const source = template.match(/<script nonce="[^"]*">([\s\S]*?)<\/script>/)[1];
const topology = JSON.parse(readFileSync(path.join(__dirname, '..', 'static', 'countries-110m.json'), 'utf8'));

function dashboard(apiOverride) {
  const nodes = new Map();
  const panels = [];
  const navigation = [];
  const trends = [];
  const document = { activeElement: null, createElement: () => element(), createDocumentFragment: () => element() };
  function element(attributes = '') {
    const attrs = new Map(Array.from(attributes.matchAll(/([\w-]+)="([^"]*)"/g), match => [match[1], match[2]]));
    return {
      dataset: Object.fromEntries(Array.from(attrs).filter(([key]) => key.startsWith('data-'))
        .map(([key, value]) => [key.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase()), value])),
      hidden: /\bhidden(?:\s|$)/.test(attributes),
      innerHTML: '', textContent: '', title: '', value: '2', open: false, children: [], firstChild: null,
      setAttribute: (key, value) => attrs.set(key, value),
      removeAttribute: key => attrs.delete(key),
      getAttribute: key => attrs.get(key),
      classList: { toggle() {}, add() {}, remove() {} },
      contains: () => false,
      querySelector: () => element(),
      querySelectorAll: () => [],
      replaceChildren() {},
      append() {},
      appendChild() {},
      insertBefore() {},
      remove() {},
      scrollIntoView() {},
      focus() { document.activeElement = this; },
    };
  }
  for (const match of markup.matchAll(/<[a-z][\w-]*\s([^>]+)>/g)) {
    const node = element(match[1]);
    const id = node.getAttribute('id');
    if (id) {
      assert.ok(!nodes.has('#' + id), 'Duplicate template ID: ' + id);
      nodes.set('#' + id, node);
    }
    if (node.dataset.views) panels.push(node);
    if (node.dataset.trend) trends.push(node);
    if ((node.getAttribute('class') || '').split(' ').includes('nav-item') && node.dataset.view) navigation.push(node);
    for (const name of ['workspace-bar', 'filters']) {
      if (node.getAttribute('class') === name) nodes.set('.' + name, node);
    }
  }
  document.querySelector = selector => {
    assert.ok(nodes.has(selector), 'Missing template element: ' + selector);
    return nodes.get(selector);
  };
  document.querySelectorAll = selector => ({
    '[data-views]': panels,
    '.side-nav [data-act="view"]': navigation,
    '[data-trend]': trends,
  }[selector] || []);
  const location = { pathname: '/', search: '?test=1', hash: '' };
  const context = vm.createContext({
    document, location, console, URLSearchParams, apiOverride,
    history: { replaceState: (_state, _title, url) => { location.hash = new URL(url, 'http://test').hash; } },
    window: { matchMedia: () => ({ matches: true }) },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    setInterval: () => 1, clearInterval() {}, setTimeout: () => 1, clearTimeout() {}, requestAnimationFrame: () => 1,
  });
  // Exercise the shipped handlers without starting timers or making network requests.
  const expose = `
    refreshMap = async () => {};
    refreshBlocks = async () => {};
    loadAssets = async () => {};
    resetFeed = () => {};
    syncControls = () => {};
    poll = async () => {};
    api = async (...args) => (apiOverride ? apiOverride(...args) : {groups: []});
    globalThis.ui = {S, BOOT, RULES, setView, currentView, pivotIp, setCountryFilter, jumpToLog, resumeRefresh, huntLogs, renderAuthPill,
      renderTelemetry, refreshLogs, renderMap, topoLines, zoomMap, sparklineHTML, renderSparklines, renderKpis, renderFwBox, renderCatTabs, renderRules};
  `;
  vm.runInContext(source.replace('{{ boot|tojson }}', JSON.stringify({
    firewall_configured: false, firewall_provider_label: 'OPNsense', block_ttl_hours: 24,
  })).replace(/\binit\(\);\s*\}\)\(\);\s*$/, expose + '\n})();'), context);
  context.ui.S.map.topology = topology;
  return { ui: context.ui, nodes, panels, navigation, trends, location };
}

test('workspace navigation shows only the requested panels and preserves filters', () => {
  const { ui, nodes, panels, navigation, location } = dashboard();
  ui.S.filters.q = '198.51.100.20';
  for (const view of ['dashboard', 'feed', 'map', 'copilot', 'assets', 'firewall']) {
    ui.setView(view, false);
    assert.equal(nodes.get('#workspace').dataset.view, view);
    for (const panel of panels) assert.equal(panel.hidden, !panel.dataset.views.split(' ').includes(view));
    assert.deepEqual(navigation.filter(n => n.getAttribute('aria-current') === 'page').map(n => n.dataset.view), [view]);
    assert.equal(ui.S.filters.q, '198.51.100.20');
    assert.equal(nodes.get('#chat').hidden, false);
    assert.equal(location.hash, view === 'dashboard' ? '' : '#' + view);
  }
  ui.S.category = 'servers';
  ui.renderCatTabs();
  assert.equal(nodes.get('#fw-box').hidden, false, 'Feed categories must not hide the separate firewall workspace');
  location.hash = '#map';
  assert.equal(ui.currentView(), 'map');
  location.hash = '#assets';
  assert.equal(ui.currentView(), 'assets');
  ui.setView('unknown', false);
  assert.equal(ui.currentView(), 'dashboard');
});

test('map IP and country pivots reveal the live feed instead of filtering a hidden panel', () => {
  const { ui, nodes } = dashboard();
  ui.S.map.data = { origins: [], flows: [], geoip_available: true };
  ui.setView('map', false);
  ui.pivotIp('198.51.100.20');
  assert.equal(nodes.get('#workspace').dataset.view, 'feed');
  assert.equal(ui.S.filters.q, '198.51.100.20');
  assert.equal(ui.S.filters.scope, 'all');
  assert.equal(ui.S.filters.status, 'all');
  ui.setView('map', false);
  ui.setCountryFilter('Canada');
  assert.equal(nodes.get('#workspace').dataset.view, 'feed');
  assert.equal(ui.S.countryFilter, 'Canada');
  assert.equal(nodes.get('#map-filter-chip').hidden, false);
  assert.match(nodes.get('#map-filter-chip').innerHTML, /Canada/);
});

test('telemetry previews are bounded, escape log content, and replace stale rows on error', () => {
  const { ui, nodes } = dashboard();
  ui.S.loading = false;
  ui.S.logs = Array.from({ length: 6 }, (_, i) => ({
    id: i + 1, received_at: '2026-01-01T12:00:00Z', triaged: true, ai_severity: 'High',
    src_ip: '198.51.100.20', summary_raw: '<img src=x onerror="alert(1)">',
  }));
  ui.renderTelemetry();
  const list = nodes.get('#telemetry-list');
  assert.equal((list.innerHTML.match(/data-act="jump-log"/g) || []).length, 4);
  assert.match(list.innerHTML, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/);
  assert.doesNotMatch(list.innerHTML, /<img|data-id="[56]"/);
  ui.S.logsFailed = true;
  ui.S.logsError = 'Unavailable <upstream>';
  ui.renderTelemetry();
  assert.match(list.innerHTML, /Telemetry unavailable: Unavailable &lt;upstream&gt;/);
  assert.doesNotMatch(list.innerHTML, /data-act="jump-log"/);
  ui.S.logsFailed = false;
  ui.S.logs = [];
  ui.renderTelemetry();
  assert.match(list.innerHTML, /No events match/);
  ui.S.grouped = true;
  ui.renderTelemetry();
  assert.match(list.innerHTML, /Signature grouping is enabled/);
});

test('map ASN ranking aggregates real occurrences and zoom stays within supported bounds', () => {
  const { ui, nodes } = dashboard();
  ui.S.map.data = {
    geoip_available: true, flows: [],
    origins: [
      { asn_org: 'Example & Co', occurrence_sum: 7 },
      { asn_org: 'Example & Co', occurrence_sum: 5 },
      { asn_org: 'Second', occurrence_sum: 10 },
      { asn_org: '<Third>', occurrence_sum: 3 },
      { asn_org: 'Fourth', occurrence_sum: 2 },
      { asn_org: 'Fifth', occurrence_sum: 1 },
      { occurrence_sum: 900 },
    ],
  };
  ui.renderMap();
  assert.doesNotMatch(nodes.get('#world-map').innerHTML, /data-map-country="Unknown"/,
    'The aggregate land layer must not cover country borders or intercept country pivots');
  const html = nodes.get('#map-asns').innerHTML;
  assert.equal((html.match(/<li>/g) || []).length, 4);
  assert.ok(html.indexOf('Example &amp; Co') < html.indexOf('Second'));
  assert.match(html, /<b>12<\/b>/);
  assert.match(html, /&lt;Third&gt;/);
  assert.doesNotMatch(html, /Fifth|900/);
  ui.zoomMap(100);
  assert.equal(ui.S.map.scale, 24);
  ui.zoomMap(0.001);
  assert.equal(ui.S.map.scale, 1);
  ui.S.map.data.origins = [];
  ui.renderMap();
  assert.match(nodes.get('#map-asns').innerHTML, /No ASN data/);
});

test('a successful grouped refresh clears a previous telemetry error', async () => {
  const { ui, nodes } = dashboard();
  ui.S.grouped = true;
  ui.S.logsFailed = true;
  ui.S.logsError = 'Previous failure';
  await ui.refreshLogs();
  assert.equal(ui.S.logsFailed, false);
  assert.equal(ui.S.logsError, '');
  assert.match(nodes.get('#telemetry-list').innerHTML, /Signature grouping is enabled/);
  assert.doesNotMatch(nodes.get('#telemetry-list').innerHTML, /Previous failure/);
});

test('sparklines use timeline values and do not fabricate activity for empty or failed data', () => {
  const { ui, trends } = dashboard();
  assert.equal(ui.sparklineHTML([]), '');
  assert.equal(ui.sparklineHTML([3]), '');
  const zero = ui.sparklineHTML([0, 0, 0]);
  assert.doesNotMatch(zero, /NaN|Infinity/);
  assert.match(zero, /0.0,26.0 80.0,26.0 160.0,26.0/);
  const activity = ui.sparklineHTML([0, 5, 10]);
  assert.match(activity, /0.0,26.0 80.0,14.5 160.0,3.0/);
  ui.S.timeline = [{total_events: 0}, {total_events: 10}];
  ui.renderSparklines();
  assert.match(trends[0].innerHTML, /polyline/);
  ui.S.timelineError = 'Unavailable';
  ui.renderSparklines();
  for (const trend of trends) assert.equal(trend.innerHTML, '');
});

test('country outlines do not draw trans-world lines at the longitude seam', () => {
  const { ui } = dashboard();
  const shapes = ui.topoLines(topology);
  for (const name of ['Fiji', 'Russia']) {
    const shape = shapes.find(entry => entry.name === name);
    assert.ok(shape);
    let previous = 0;
    for (const point of shape.d.matchAll(/([ML])(-?[\d.]+),(-?[\d.]+)/g)) {
      const x = Number(point[2]);
      if (point[1] === 'L') assert.ok(Math.abs(x - previous) < 500, name + ' crosses the entire map');
      previous = x;
    }
  }
  const antarctica = shapes.find(entry => entry.name === 'Antarctica');
  const x = Array.from(antarctica.d.matchAll(/[ML](-?[\d.]+),/g), point => Number(point[1]));
  assert.ok(Math.max(...x) - Math.min(...x) > 990, 'Keep the polar landmass across both edges');
});

test('blocked metric distinguishes zero active blocks from unconfigured or unavailable data', () => {
  const { ui, nodes } = dashboard();
  ui.renderFwBox();
  assert.equal(nodes.get('#kpi-blocked').textContent, '-');
  assert.equal(nodes.get('#kpi-blocked-sub').textContent, 'Not configured');
  ui.BOOT.firewall_configured = true;
  ui.renderFwBox();
  assert.equal(nodes.get('#kpi-blocked').textContent, '-');
  ui.S.blocks.loaded = true;
  ui.renderFwBox();
  assert.equal(nodes.get('#kpi-blocked').textContent, '0 IPs');
  ui.S.blocks.error = 'Connection refused';
  ui.renderFwBox();
  assert.equal(nodes.get('#kpi-blocked').textContent, '-');
  assert.equal(nodes.get('#kpi-blocked-sub').title, 'Connection refused');
});

test('map clusters overlapping pins at low zoom and spiderfies with city labels at high zoom', () => {
  const { ui, nodes } = dashboard();
  ui.S.map.data = {
    geoip_available: true,
    home: { lat: 41.88, lon: -87.63, label: 'Home' },
    flows: [{ src_ip: '8.8.8.8', dest_ip: '10.0.0.5', target_label: 'Server:443' }],
    origins: [
      { src_ip: '8.8.8.8', src_lat: 39.04, src_lon: -77.49, city: 'Ashburn', country_name: 'United States', event_count: 4, occurrence_sum: 4, max_severity: 'High' },
      { src_ip: '1.1.1.1', src_lat: 39.04, src_lon: -77.49, city: 'Ashburn', country_name: 'United States', event_count: 2, occurrence_sum: 2, max_severity: 'Low' },
    ],
  };
  ui.renderMap();
  assert.match(nodes.get('#world-map').innerHTML, /class="map-cluster"/);
  assert.equal(nodes.get('#map-zoom-level').textContent, '1.0×');

  ui.zoomMap(8, 285, 142);
  assert.equal(ui.S.map.scale, 8);
  assert.equal(nodes.get('#map-zoom-level').textContent, '8.0×');
  const zoomedSvg = nodes.get('#world-map').innerHTML;
  assert.doesNotMatch(zoomedSvg, /class="map-cluster"/);
  assert.match(zoomedSvg, /class="map-spoke"/);
  assert.match(zoomedSvg, /data-map-ip="8\.8\.8\.8"/);
  assert.match(zoomedSvg, /data-map-ip="1\.1\.1\.1"/);
  assert.match(zoomedSvg, /class="map-city-lbl"[^>]*>Ashburn</);

  // Connection filters: direction, status, and search query
  ui.S.map.data.flows = [
    { src_ip: '8.8.8.8', dest_ip: '10.0.0.5', dest_port: 443, target_label: 'Server:443', direction: 'inbound', is_blocked: false },
    { src_ip: '1.1.1.1', dest_ip: '10.0.0.6', dest_port: 80, target_label: 'Proxy:80', direction: 'outbound', is_blocked: true },
  ];
  ui.S.map.data.origins[1].is_blocked = true;
  ui.S.map.direction = 'outbound';
  ui.renderMap();
  assert.match(nodes.get('#world-map').innerHTML, /data-map-ip="1\.1\.1\.1"/);
  assert.doesNotMatch(nodes.get('#world-map').innerHTML, /data-map-ip="8\.8\.8\.8"/);

  ui.S.map.direction = '';
  ui.S.map.status = 'active';
  ui.renderMap();
  assert.match(nodes.get('#world-map').innerHTML, /data-map-ip="8\.8\.8\.8"/);
  assert.doesNotMatch(nodes.get('#world-map').innerHTML, /data-map-ip="1\.1\.1\.1"/);

  ui.S.map.status = 'all';
  ui.S.map.q = 'port:443';
  ui.renderMap();
  assert.match(nodes.get('#world-map').innerHTML, /data-map-ip="8\.8\.8\.8"/);
  assert.doesNotMatch(nodes.get('#world-map').innerHTML, /data-map-ip="1\.1\.1\.1"/);
});

test('renderKpis computes AI Triaged percentage and renderTelemetry formats full timestamps', () => {
  const { ui, nodes } = dashboard();
  ui.S.stats = {
    total_logs: 148204, critical_high: 312, critical_high_open: { Critical: 12, High: 300 },
    critical_high_resolved: 0, triaged: 90, pending_triage: 10, severity_counts: {}, format_counts: {},
  };
  ui.renderKpis();
  assert.equal(nodes.get('#kpi-total').textContent, '148,204');
  assert.equal(nodes.get('#kpi-ch').textContent, '312');
  assert.equal(nodes.get('#kpi-triaged').textContent, '90%');
  assert.match(nodes.get('#kpi-triaged-sub').textContent, /90 triaged.*10 pending/);

  ui.S.loading = false;
  ui.S.logs = [{
    id: 42, received_at: '2026-05-23T16:17:48', triaged: true, ai_severity: 'Critical',
    log_format: 'filterlog', src_ip: '185.220.101.12', summary_raw: 'TCP block on port 22/80 <script>',
  }];
  ui.renderTelemetry();
  const html = nodes.get('#telemetry-list').innerHTML;
  assert.match(html, /2026-05-23 \d{2}:\d{2}:\d{2}/);
  assert.match(html, />TCP DROP</);
  assert.match(html, /&lt;script&gt;/);
  assert.doesNotMatch(html, /<script>/);
});

test('blocks sparkline plots timeline block counts when firewall blocks are loaded', () => {
  const { ui, trends } = dashboard();
  const blockTrend = trends.find(t => t.dataset.trend === 'blocks');
  assert.ok(blockTrend);
  ui.S.timeline = [
    { start: '2026-05-23T10:00:00Z', end: '2026-05-23T11:00:00Z', total_events: 1 },
    { start: '2026-05-23T11:00:00Z', end: '2026-05-23T12:00:00Z', total_events: 2 },
  ];
  ui.S.blocks.loaded = true;
  ui.S.blocks.list = [{ ip: '198.51.100.1', blocked_at: '2026-05-23T11:15:00Z' }];
  ui.renderSparklines();
  assert.equal(blockTrend.innerHTML, '');
  ui.BOOT.firewall_configured = true;
  ui.renderSparklines();
  assert.match(blockTrend.innerHTML, /0\.0,26\.0 160\.0,3\.0/);
});

test('GUI markup and dynamic labels use Firewall instead of OPNsense', () => {
  const bodyHtml = markup.split('<body>')[1].replace(/id="st-opnsense"/g, '').replace(/data-act="opnsense-ping"/g, '');
  assert.doesNotMatch(bodyHtml, /OPNsense/i);
  const { ui, nodes } = dashboard();
  ui.BOOT.firewall_configured = true;
  ui.renderFwBox();
  assert.match(nodes.get('#kpi-blocked-sub').title, /Firewall$/);
});

test('jumpToLog from chat pauses auto-refresh with visible resume banner and huntLogs shows waiting state', async () => {
  let resolveNlQuery;
  const { ui, nodes } = dashboard(async (url) => {
    if (url === '/api/logs/nl-query') {
      return await new Promise((resolve) => { resolveNlQuery = resolve; });
    }
    return {};
  });
  nodes.get('#sel-refresh').value = '2';
  ui.S.logs = [
    { id: 43, received_at: '2026-05-23T16:18:00', summary_raw: 'Other event' },
    { id: 42, received_at: '2026-05-23T16:17:48', summary_raw: 'Test event' },
  ];
  await ui.jumpToLog(42, { pauseRefresh: true });
  assert.equal(nodes.get('#sel-refresh').value, '0');
  assert.equal(nodes.get('#live').dataset.state, 'paused');
  assert.equal(nodes.get('#refresh-paused-banner').hidden, false);
  assert.match(nodes.get('#refresh-paused-text').textContent, /paused.*#42/i);
  assert.equal(ui.S.logs[0].id, 42);
  assert.ok(ui.S.expanded.has(42));

  ui.resumeRefresh();
  assert.equal(nodes.get('#sel-refresh').value, '2');
  assert.equal(nodes.get('#refresh-paused-banner').hidden, true);

  const submitBtn = { disabled: false, innerHTML: 'Search with Ollama' };
  nodes.get('#hunt-question').value = 'show ssh scans';
  const huntPromise = ui.huntLogs({ preventDefault() {}, submitter: submitBtn });
  assert.equal(submitBtn.disabled, true);
  assert.match(submitBtn.innerHTML, /Searching\.\.\./);
  assert.match(nodes.get('#hunt-status').textContent, /Searching logs with Ollama/);
  assert.match(nodes.get('#hunt-results').innerHTML, /Waiting for Ollama/);

  resolveNlQuery({ summary: '1 matching alert', limit_reached: false, filters: { q: 'ssh' }, alerts: [] });
  await huntPromise;
  assert.equal(submitBtn.disabled, false);
  assert.equal(submitBtn.innerHTML, 'Search with Ollama');
  assert.equal(nodes.get('#hunt-status').textContent, '1 matching alert');
});

test('firewall rules filter/sort by IP, MAC, and #eventID and settings tabs render descriptions and field hints', () => {
  const { ui, nodes } = dashboard();
  ui.BOOT.firewall_configured = true;
  ui.S.blocks.loaded = true;
  ui.S.blocks.list = [
    { ip: '10.0.0.20', reason: 'SSH scan #105 MAC aa:bb:cc:dd:ee:ff', severity: 'High', blocked_at: '2026-05-23T12:00:00Z' },
    { ip: '10.0.0.2', reason: 'Port sweep #88', severity: 'Critical', blocked_at: '2026-05-23T12:05:00Z' },
  ];
  ui.S.blocks.sort = 'ip_asc';
  ui.renderFwBox();
  const sortedHtml = nodes.get('#fw-active-list').innerHTML;
  assert.ok(sortedHtml.indexOf('10.0.0.2') < sortedHtml.indexOf('10.0.0.20'));

  ui.S.blocks.q = '#105';
  ui.renderFwBox();
  assert.match(nodes.get('#fw-active-list').innerHTML, /10\.0\.0\.20/);
  assert.doesNotMatch(nodes.get('#fw-active-list').innerHTML, /10\.0\.0\.2"/);

  ui.S.blocks.q = 'aa-bb-cc-dd-ee-ff';
  ui.renderFwBox();
  assert.match(nodes.get('#fw-active-list').innerHTML, /10\.0\.0\.20/);

  for (const tab of ['mutes', 'labels', 'inventory', 'integrations', 'operations', 'users']) {
    ui.RULES.tab = tab;
    ui.renderRules();
    const html = nodes.get('#settings-body').innerHTML;
    assert.match(html, /class="settings-tab-desc"/);
    if (tab !== 'users') assert.match(html, /class="field-hint"/);
  }

  ui.BOOT.auth = { auth_enabled: true, auth_mode: 'local', okta_enabled: false, user: { id: 1, username: 'admin', role: 'admin', auth_provider: 'local' } };
  ui.renderAuthPill();
  assert.equal(nodes.get('#auth-user-pill').hidden, false);
  assert.equal(nodes.get('#auth-user-name').textContent, 'admin (admin)');
  ui.RULES.tab = 'users';
  ui.RULES.users = [{ id: 1, username: 'admin', auth_provider: 'local', role: 'admin', is_active: true, created_at: '2026-05-23T00:00:00Z' }];
  ui.renderRules();
  assert.match(nodes.get('#settings-body').innerHTML, /Change Your Password/);
  assert.match(nodes.get('#settings-body').innerHTML, /Create Local User/);
  assert.match(nodes.get('#settings-body').innerHTML, /class="field-hint"/);
});
