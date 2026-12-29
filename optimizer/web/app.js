let DATA = null;
let ROUTES_DATA = null;
let DISC_DATA = [];
let DISC_FILTER = 'recommended';
let CUR_EXP = 'clash';
let POLL_TIMER = null;

// Hub P3 多节点状态
let HUB_ENABLED = false;
let HUB_APP_VERSION = '';
let HUB_API_VERSION = 1;
let VIEW_MODE = 'node'; // 'overview' | 'node'
let CURRENT_NODE = null;
let HUB_OVERVIEW = null;
let HUB_NODES = [];
let SWITCH_SEQ = 0;
let NODE_ABORT_CTRL = null;
let HUB_POLL_TIMER = null;
let MODAL_EDIT_ID = null;

function esc(s){
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function toast(msg, isErr=false){
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.borderColor = isErr ? 'var(--err)' : 'var(--accent)';
  el.style.display = 'block';
  clearTimeout(window._tt);
  window._tt = setTimeout(()=> el.style.display='none', 3800);
}

function resolveApiUrl(url){
  if(!HUB_ENABLED || !CURRENT_NODE) return url;
  if(
    url.startsWith('/api/hub/') ||
    url.startsWith('/api/nodes/') ||
    url.startsWith('/api/login') ||
    url.startsWith('/api/logout') ||
    url.startsWith('/api/auth/check')
  ){
    return url;
  }
  return `/api/nodes/${encodeURIComponent(CURRENT_NODE)}/${url.replace(/^\//, '')}`;
}

function isNodeScopedUrl(url){
  return url.startsWith('/api/nodes/');
}

async function api(url, opts={}){
  const {skipNodeResolve = false, signal: customSignal, ...fetchOpts} = opts;
  const targetUrl = skipNodeResolve ? url : resolveApiUrl(url);
  const attachNodeAbort = HUB_ENABLED && VIEW_MODE === 'node' && !skipNodeResolve && isNodeScopedUrl(targetUrl) && NODE_ABORT_CTRL;
  const signal = customSignal || (attachNodeAbort ? NODE_ABORT_CTRL.signal : undefined);

  const res = await fetch(targetUrl, {
    headers: {'Content-Type':'application/json', ...(fetchOpts.headers || {})},
    credentials: 'same-origin',
    ...fetchOpts,
    ...(signal ? {signal} : {}),
  });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  if(res.status === 401){
    const errCode = (data && typeof data === 'object') ? data.error : '';
    const isAdminSessionExpired = !isNodeScopedUrl(targetUrl) || errCode === 'unauthorized' || errCode === 'hub endpoints require admin login';
    if(isAdminSessionExpired){
      showLogin();
      throw new Error('未登录');
    }
  }
  return {status: res.status, data};
}

function stopAllTimers(){
  clearTimeout(POLL_TIMER);
  POLL_TIMER = null;
  clearTimeout(HUB_POLL_TIMER);
  HUB_POLL_TIMER = null;
}

function showLogin(){
  stopAllTimers();
  if(NODE_ABORT_CTRL){ NODE_ABORT_CTRL.abort(); NODE_ABORT_CTRL = null; }
  document.getElementById('loginView').classList.remove('hidden');
  document.getElementById('appView').classList.add('hidden');
}

function showApp(){
  document.getElementById('loginView').classList.add('hidden');
  document.getElementById('appView').classList.remove('hidden');
}

document.getElementById('loginForm').addEventListener('submit', async (e)=>{
  e.preventDefault();
  document.getElementById('loginErr').textContent = '';
  const pwd = document.getElementById('pwdInput').value;
  const r = await fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({password:pwd})});
  if(r.ok){
    showApp();
    await bootstrapAfterAuth();
  } else {
    document.getElementById('loginErr').textContent = '密码错误，请重试';
  }
});

async function logout(){
  stopAllTimers();
  await fetch('/api/logout', {method:'POST'});
  showLogin();
}

function fmtTs(ts){
  if(!ts) return '尚未测速';
  return new Date(ts*1000).toLocaleString('zh-CN', {hour12:false});
}

function parseHashTarget(){
  const h = (location.hash || '').trim();
  if(h.startsWith('#node=')){
    const nid = decodeURIComponent(h.slice('#node='.length)).trim();
    return nid || null;
  }
  return null;
}

function setHash(targetHash){
  if(location.hash === targetHash) return;
  try{
    history.replaceState(null, '', targetHash);
  }catch(_){
    location.hash = targetHash;
  }
}

window.addEventListener('hashchange', ()=>{
  if(!HUB_ENABLED) return;
  const target = parseHashTarget();
  if(target !== CURRENT_NODE || (target === null && VIEW_MODE !== 'overview')){
    switchNode(target, {fromHash: true});
  }
});

async function bootstrapAfterAuth(){
  const r = await fetch('/api/auth/check', {credentials:'same-origin'});
  const d = await r.json();
  HUB_ENABLED = !!d.hub_enabled;
  HUB_APP_VERSION = d.app_version || '';
  HUB_API_VERSION = d.api_version || 1;

  if(!HUB_ENABLED){
    document.getElementById('hubNavBar').classList.add('hidden');
    document.getElementById('hubOverviewView').classList.add('hidden');
    document.getElementById('activeNodeBanner').classList.add('hidden');
    document.getElementById('nodeDetailView').classList.remove('hidden');
    document.getElementById('singleNodeHeaderActions').classList.remove('hidden');
    VIEW_MODE = 'node';
    CURRENT_NODE = null;
    await loadStatus(false);
    loadRoutes(false);
    loadDiscovery(false);
    loadExport(CUR_EXP);
    return;
  }

  document.getElementById('hubNavBar').classList.remove('hidden');
  await loadHubOverview(false);
  const hashNode = parseHashTarget();
  const nodes = (HUB_OVERVIEW && HUB_OVERVIEW.nodes) || [];
  const exists = hashNode && nodes.some(n => n.id === hashNode);
  if(exists){
    await switchNode(hashNode, {fromHash: true});
  } else {
    await switchNode(null, {fromHash: false});
  }
}

function scheduleHubPoll(){
  clearTimeout(HUB_POLL_TIMER);
  if(!HUB_ENABLED) return;
  const intervalMs = VIEW_MODE === 'overview' ? 5000 : 10000;
  HUB_POLL_TIMER = setTimeout(async ()=>{
    if(!HUB_ENABLED) return;
    await loadHubOverview(false);
    scheduleHubPoll();
  }, intervalMs);
}

function scheduleNodeStatusPoll(scanning=false){
  clearTimeout(POLL_TIMER);
  if(VIEW_MODE !== 'node') return;
  if(!HUB_ENABLED && !scanning) return;
  const intervalMs = scanning ? 3000 : 5000;
  POLL_TIMER = setTimeout(()=> loadStatus(false), intervalMs);
}

async function switchNode(nodeId, opts={}){
  if(!HUB_ENABLED) return;
  SWITCH_SEQ += 1;
  const seq = SWITCH_SEQ;
  clearTimeout(POLL_TIMER);
  POLL_TIMER = null;
  if(NODE_ABORT_CTRL){
    NODE_ABORT_CTRL.abort();
    NODE_ABORT_CTRL = null;
  }

  DATA = null;
  ROUTES_DATA = null;
  DISC_DATA = [];
  resetRouteForm();

  if(!nodeId){
    VIEW_MODE = 'overview';
    CURRENT_NODE = null;
    if(!opts.fromHash) setHash('#overview');
    document.getElementById('hubOverviewView').classList.remove('hidden');
    document.getElementById('activeNodeBanner').classList.add('hidden');
    document.getElementById('nodeDetailView').classList.add('hidden');
    document.getElementById('singleNodeHeaderActions').classList.add('hidden');
    renderHubNav();
    await loadHubOverview(false);
    if(seq === SWITCH_SEQ) scheduleHubPoll();
    return;
  }

  VIEW_MODE = 'node';
  CURRENT_NODE = nodeId;
  NODE_ABORT_CTRL = new AbortController();
  if(!opts.fromHash) setHash('#node=' + encodeURIComponent(nodeId));

  document.getElementById('hubOverviewView').classList.add('hidden');
  document.getElementById('activeNodeBanner').classList.remove('hidden');
  document.getElementById('nodeDetailView').classList.remove('hidden');
  document.getElementById('singleNodeHeaderActions').classList.remove('hidden');
  renderHubNav();
  renderActiveNodeBanner();

  // 清空旧节点残影避免短暂串数据
  document.getElementById('ebActiveIp').textContent = '加载中...';
  document.getElementById('ebColo').textContent = '--';
  document.getElementById('ebTtfb').textContent = '--';
  document.getElementById('ebSpeed').textContent = '--';
  document.getElementById('tnActiveEdges').innerHTML = '<span class="edge-chip muted">加载中...</span>';
  document.getElementById('routesTbody').innerHTML = '<tr><td colspan="4" class="muted">加载中...</td></tr>';
  document.getElementById('discTbody').innerHTML = '<tr><td colspan="6" class="muted">加载中...</td></tr>';

  scheduleHubPoll();
  await loadStatus(false);
  if(seq !== SWITCH_SEQ) return;
  loadRoutes(false);
  loadDiscovery(false);
  loadExport(CUR_EXP);
}

function renderHubNav(){
  if(!HUB_ENABLED) return;
  const ovBtn = document.getElementById('navOverviewBtn');
  ovBtn.classList.toggle('active', VIEW_MODE === 'overview');
  const counts = (HUB_OVERVIEW && HUB_OVERVIEW.counts) || {};
  const ovDot = ovBtn.querySelector('.dot');
  if(ovDot){
    const allOk = (counts.total || 0) > 0 && (counts.offline || 0) === 0 && (counts.degraded || 0) === 0 && (counts.tunnel_down || 0) === 0;
    ovDot.className = allOk ? 'dot' : (((counts.online || 0) > 0 || (counts.tunnel_down || 0) > 0) ? 'dot warn' : 'dot off');
  }

  const nodes = (HUB_OVERVIEW && HUB_OVERVIEW.nodes) || [];
  document.getElementById('hubNodePills').innerHTML = nodes.map(n=>{
    const active = VIEW_MODE === 'node' && CURRENT_NODE === n.id;
    const dotCls = n.health === 'healthy' ? 'dot' : ((n.health === 'degraded' || n.health === 'tunnel_down') ? 'dot warn' : 'dot off');
    const tag = !n.enabled ? '停用' : (n.online ? '' : (n.health === 'tunnel_down' ? '隧道中断' : '离线'));
    return `<button class="node-pill ${active ? 'active' : ''}" type="button" onclick="switchNode('${esc(n.id)}')">
      <span class="${dotCls}"></span>
      <span>${esc(n.name || n.id)}</span>
      ${tag ? `<span class="sub">(${esc(tag)})</span>` : ''}
    </button>`;
  }).join('');
}

function renderActiveNodeBanner(){
  if(!HUB_ENABLED || VIEW_MODE !== 'node' || !CURRENT_NODE) return;
  const nodes = (HUB_OVERVIEW && HUB_OVERVIEW.nodes) || [];
  const node = nodes.find(n => n.id === CURRENT_NODE);
  const dotCls = node
    ? (node.health === 'healthy' ? 'dot' : ((node.health === 'degraded' || node.health === 'tunnel_down') ? 'dot warn' : 'dot off'))
    : 'dot warn';
  document.getElementById('bannerDot').className = dotCls;
  document.getElementById('bannerNodeName').textContent = node
    ? `${node.name || node.id} (${node.id})`
    : CURRENT_NODE;

  const metaParts = [];
  if(node){
    metaParts.push(node.mode === 'local' ? 'Hub本机' : '远端Agent');
    if(node.summary && node.summary.base_domain) metaParts.push(node.summary.base_domain);
    if(node.summary && node.summary.tunnel_name) metaParts.push(`隧道:${node.summary.tunnel_name}`);
    if(node.mgmt_rtt_ms != null) metaParts.push(`管理RTT:${node.mgmt_rtt_ms}ms`);
    if(node.app_version) metaParts.push(`v${node.app_version}`);
    if(!node.online && node.heartbeat_fresh) metaParts.push('进程在线(心跳正常)/隧道中断');
    else if(!node.online && node.error) metaParts.push(`状态异常:${node.error}`);
  } else if(DATA){
    metaParts.push(DATA.base_domain || '');
    metaParts.push(`隧道:${DATA.tunnel_name || 'tunnel'}`);
  }
  document.getElementById('bannerNodeMeta').textContent = metaParts.filter(Boolean).join(' · ') || '连接中...';

  const warnEl = document.getElementById('bannerVersionWarn');
  if(node && (node.online || node.process_online) && node.version_ok === false){
    warnEl.textContent = `版本提示: Agent v${node.app_version || '?'} / API v${node.api_version || '?'}`;
    warnEl.classList.remove('hidden');
  } else {
    warnEl.classList.add('hidden');
  }

  const urlEl = document.getElementById('bannerNodeUrl');
  if(node && node.public_url){
    urlEl.href = node.public_url;
    urlEl.classList.remove('hidden');
  } else {
    urlEl.classList.add('hidden');
  }
}

async function loadHubOverview(showToast=false){
  try{
    const {status, data} = await api('/api/hub/overview', {skipNodeResolve: true});
    if(status === 200 && data && data.ok){
      HUB_OVERVIEW = data;
      renderHubNav();
      if(VIEW_MODE === 'overview'){
        renderHubOverview();
      } else if(VIEW_MODE === 'node'){
        renderActiveNodeBanner();
      }
      if(showToast) toast('全局总览已刷新');
    }
  }catch(e){
    if(e.name !== 'AbortError' && showToast) toast('刷新全局总览失败', true);
  }
}

function renderHubOverview(){
  if(!HUB_OVERVIEW) return;
  const c = HUB_OVERVIEW.counts || {};
  document.getElementById('hubOverviewUpdated').textContent =
    `同步时间: ${fmtTs(HUB_OVERVIEW.generated_at)} · Hub v${HUB_OVERVIEW.app_version || HUB_APP_VERSION || '1.0'}`;

  const dot = document.getElementById('healthDot');
  if(VIEW_MODE === 'overview'){
    dot.className = ((c.total || 0) > 0 && (c.offline || 0) === 0 && (c.degraded || 0) === 0 && (c.tunnel_down || 0) === 0)
      ? 'dot'
      : (((c.online || 0) > 0 || (c.tunnel_down || 0) > 0) ? 'dot warn' : 'dot off');
    document.getElementById('subtitle').textContent =
      `多节点统一控制台 · 共 ${c.total || 0} 个节点（在线 ${c.online || 0} / 健康 ${c.healthy || 0} / 降级 ${c.degraded || 0} / 隧道中断 ${c.tunnel_down || 0} / 离线 ${c.offline || 0}）`;
  }

  document.getElementById('hubStatsGrid').innerHTML = `
    <div class="hub-stat-card"><label>纳管节点总数</label><span>${c.total ?? 0}</span></div>
    <div class="hub-stat-card"><label>当前在线</label><span style="color:var(--ok)">${c.online ?? 0}</span></div>
    <div class="hub-stat-card"><label>全链路健康</label><span style="color:var(--ok)">${c.healthy ?? 0}</span></div>
    <div class="hub-stat-card"><label>链路降级</label><span style="color:var(--warn)">${c.degraded ?? 0}</span></div>
    <div class="hub-stat-card"><label>隧道中断</label><span style="color:var(--warn)">${c.tunnel_down ?? 0}</span></div>
    <div class="hub-stat-card"><label>整机离线</label><span style="color:var(--err)">${c.offline ?? 0}</span></div>
  `;

  const nodes = HUB_OVERVIEW.nodes || [];
  document.getElementById('hubNodeGrid').innerHTML = nodes.length ? nodes.map(n=>{
    const s = n.summary || {};
    const procOnline = Boolean(n.online || n.process_online);
    const cardCls = n.health === 'offline' ? 'offline' : ((n.health === 'degraded' || n.health === 'tunnel_down') ? 'degraded' : '');
    const dotCls = n.health === 'healthy' ? 'dot' : ((n.health === 'degraded' || n.health === 'tunnel_down') ? 'dot warn' : 'dot off');
    const healthBadge = n.health === 'healthy'
      ? '<span class="badge ok">健康</span>'
      : (n.health === 'degraded'
        ? '<span class="badge warn">降级</span>'
        : (n.health === 'tunnel_down'
          ? '<span class="badge warn">隧道中断</span>'
          : (n.health === 'clock_skew'
            ? '<span class="badge err">时钟偏移</span>'
            : (n.health === 'auth_error' ? '<span class="badge err">鉴权失败</span>' : '<span class="badge err">整机离线</span>'))));
    const hbBadge = (!n.online && n.heartbeat_fresh)
      ? '<span class="badge ok" title="单向心跳正常">进程在线</span>'
      : '';
    const modeBadge = `<span class="badge">${n.mode === 'local' ? 'LOCAL' : 'REMOTE'}</span>`;
    const verBadge = (procOnline && n.version_ok === false)
      ? `<span class="badge warn" title="Agent 与 Hub API 版本不一致">v${esc(n.app_version || '?')}</span>`
      : '';
    const ebTxt = s.eyeball_ip
      ? `${esc(s.eyeball_ip)}${s.eyeball_colo ? ` (${esc(s.eyeball_colo)})` : ''}`
      : (procOnline ? '待测速' : '--');
    const ebPerf = s.eyeball_ttfb_ms != null
      ? `${s.eyeball_ttfb_ms}ms / ${s.eyeball_speed_mbps ?? '--'}MB/s`
      : '--';
    const tnTxt = procOnline
      ? `${s.tunnel_ha_connections ?? 0}/4 · ${s.tunnel_rtt_ms != null ? s.tunnel_rtt_ms + 'ms' : (s.tunnel_protocol || 'auto')}`
      : '--';
    const routesTxt = n.online
      ? `${s.routes_count ?? 0} 条 · 管理RTT ${n.mgmt_rtt_ms != null ? n.mgmt_rtt_ms + 'ms' : '--'}`
      : (n.heartbeat_fresh
        ? `进程在线 · 心跳 ${fmtTs(n.last_heartbeat_at)} · 公网隧道不可达`
        : (n.error ? `异常: ${esc(n.error)}` : '整机离线'));
    const scanningTxt = (s.eyeball_scanning || s.tunnel_scanning)
      ? '<span class="badge auto">测速中</span>'
      : '';

    return `<div class="node-card ${cardCls}">
      <div class="node-card-head">
        <div class="node-card-title">
          <span class="${dotCls}"></span>
          <span>${esc(n.name || n.id)}</span>
          <span class="sub mono">${esc(n.id)}</span>
        </div>
        <div class="row" style="gap:4px">
          ${scanningTxt}${hbBadge}${verBadge}${modeBadge}${healthBadge}
        </div>
      </div>
      <div class="sub" style="margin-bottom:8px">
        ${esc(s.base_domain || '--')} · ${esc(s.tunnel_name || '--')} · ${esc(s.platform || '--')} (${esc(s.runtime || '--')})
      </div>
      <div class="node-card-kv">
        <div><label>访客优选 IP</label><span>${ebTxt}</span></div>
        <div><label>TTFB / 下载</label><span>${ebPerf}</span></div>
        <div><label>回源 HA / RTT</label><span>${tnTxt}</span></div>
        <div><label>${n.online ? '受管路由 / 延迟' : '诊断信息'}</label><span class="${n.online?'':'muted'}">${routesTxt}</span></div>
      </div>
      <div class="row" style="justify-content:space-between;margin-top:4px">
        <div class="row" style="gap:6px">
          <button class="sm primary" type="button" onclick="switchNode('${esc(n.id)}')">进入控制台 →</button>
          <button class="sm" type="button" onclick="hubScanNode('${esc(n.id)}')" ${n.online?'':'disabled'}>测速</button>
        </div>
        <button class="sm" type="button" onclick="openNodeModal('${esc(n.id)}')">配置</button>
      </div>
    </div>`;
  }).join('') : '<div class="card"><span class="muted">暂无纳管节点，点击右上角「+ 新增节点」开始接入</span></div>';
}

async function hubScanAll(){
  const btn = document.getElementById('btnHubScanAll');
  if(btn) btn.disabled = true;
  try{
    toast('正在向所有在线节点下发全链路测速指令...');
    const {status, data} = await api('/api/hub/scan-all', {
      method: 'POST',
      body: JSON.stringify({target:'all', auto_switch:true}),
      skipNodeResolve: true,
    });
    if(status === 200 && data.ok){
      toast(`已触发 ${data.triggered ?? 0} 个在线节点开始测速`);
      setTimeout(()=> loadHubOverview(false), 1500);
    } else {
      toast((data && data.error) || '全节点测速触发失败', true);
    }
  } finally {
    if(btn) btn.disabled = false;
  }
}

async function hubScanNode(nodeId){
  try{
    toast(`正在触发节点 ${nodeId} 全链路测速...`);
    const {status, data} = await api(`/api/nodes/${encodeURIComponent(nodeId)}/api/scan`, {
      method: 'POST',
      body: JSON.stringify({target:'all', sync:false, auto_switch:true}),
      skipNodeResolve: true,
    });
    if(status >= 200 && status < 300 && data && data.ok){
      toast(`节点 ${nodeId} 已开始测速`);
      setTimeout(()=> loadHubOverview(false), 1500);
    } else {
      toast((data && data.error) || `节点 ${nodeId} 测速触发失败`, true);
    }
  }catch(e){
    if(e.name !== 'AbortError') toast(`节点 ${nodeId} 测速请求异常`, true);
  }
}

async function callMutatingApiWithOp(path, body, progressFn){
  const seq = SWITCH_SEQ;
  const targetNode = CURRENT_NODE;
  const hubAtCall = HUB_ENABLED;
  const reqUrl = path + (path.includes('?') ? '&' : '?') + 'async=1';
  const {status, data} = await api(reqUrl, {
    method: 'POST',
    body: JSON.stringify(body),
  });

  if(!(status === 202 && data && data.async && data.op_id)){
    return {status, data};
  }

  const opId = data.op_id;
  for(let i = 0; i < 55; i++){
    await new Promise(r => setTimeout(r, 700));
    if(seq !== SWITCH_SEQ){
      const err = new Error('switched');
      err.name = 'AbortError';
      throw err;
    }
    if(progressFn) progressFn(i);
    const opUrl = (hubAtCall && targetNode)
      ? `/api/nodes/${encodeURIComponent(targetNode)}/api/ops/${encodeURIComponent(opId)}`
      : `/api/ops/${encodeURIComponent(opId)}`;
    const res = await api(opUrl, {skipNodeResolve: true});
    const op = res.data || {};
    if(res.status === 200 && op.ok){
      if(op.status === 'done'){
        return {status: 200, data: op.result || {ok: true}};
      }
      if(op.status === 'failed'){
        return {status: 400, data: op.result || {ok: false, error: op.error || '操作失败'}};
      }
    } else if(res.status >= 400){
      return {status: res.status, data: op};
    }
  }
  return {status: 504, data: {ok: false, error: '异步操作轮询超时，请稍后刷新状态'}};
}

function switchTab(name){
  document.querySelectorAll('.tabs button').forEach(b=> b.classList.toggle('active', b.dataset.tab===name));
  ['routes','eyeball','tunnel','export','settings'].forEach(t=> document.getElementById('tab-'+t).classList.toggle('hidden', t!==name));
  if(name==='export') loadExport(CUR_EXP);
  if(name==='routes'){ loadRoutes(false); loadDiscovery(false); }
}

function render(){
  if(!DATA) return;
  const st = DATA.state;
  const eb = st.eyeball;
  const tn = st.tunnel;
  const m = tn.live_metrics || {};

  const rtLabel = DATA.runtime === 'native' ? `原生守护 (${DATA.platform || 'Host'})` : `Docker (${DATA.platform || 'Linux'})`;
  document.getElementById('subtitle').textContent =
    `隧道: ${DATA.tunnel_name || 'tunnel'} · 模式: ${rtLabel} · 受管域名: ${(DATA.managed_hosts || []).join(', ')} · 内置优选 DNS: ${DATA.lan_ip}:${DATA.dns_port}`;
  document.getElementById('verifyHostLabel').textContent = DATA.verify_host;
  document.getElementById('dnsTip').textContent =
    `内置轻量优选 DNS 已监听在 ${DATA.lan_ip}:${DATA.dns_port}（UDP），路由器或 Clash nameserver-policy 指向该地址即可全自动跟随当前最快节点。`;

  const dot = document.getElementById('healthDot');
  dot.className = (m.ha_connections >= 2) ? 'dot' : 'dot warn';

  const ebBadge = document.getElementById('ebModeBadge');
  ebBadge.textContent = eb.scanning ? '测速中...' : (eb.mode==='manual' ? '手动锁定' : '自动择优');
  ebBadge.className = 'badge ' + (eb.mode==='manual' ? 'manual' : 'auto');
  document.getElementById('ebActiveIp').textContent = eb.active_ip || '等待首次测速';
  document.getElementById('ebColo').textContent = eb.active_colo || '--';
  document.getElementById('ebTtfb').textContent = eb.active_ttfb_ms != null ? `${eb.active_ttfb_ms} ms` : '--';
  document.getElementById('ebSpeed').textContent = eb.active_speed_mbps != null ? `${eb.active_speed_mbps} MB/s` : '--';
  document.getElementById('ebScanTime').textContent = '上次测速: ' + fmtTs(eb.last_scan_at);
  document.getElementById('btnScanEb').disabled = !!eb.scanning;

  const tnBadge = document.getElementById('tnModeBadge');
  const tnModeTxt = tn.mode==='manual' ? '手动锁定' : (tn.mode==='cf-default' ? 'CF 默认发现' : '自动择优');
  tnBadge.textContent = tn.scanning ? '扫描中...' : tnModeTxt;
  tnBadge.className = 'badge ' + (tn.mode==='manual' ? 'manual' : 'auto');
  const edgeWrap = document.getElementById('tnActiveEdges');
  const edges = tn.active_edges || [];
  edgeWrap.innerHTML = edges.length
    ? edges.map(e=>`<span class="edge-chip">${esc(e)}</span>`).join('')
    : '<span class="edge-chip muted">Cloudflare 自动发现 (未固定 --edge)</span>';
  const locs = (m.locations || []).map(x=>x.location).join(', ');
  document.getElementById('tnHa').textContent = `${m.ha_connections || 0}/4` + (locs ? ` (${locs})` : '');
  document.getElementById('tnRtt').textContent = m.avg_smoothed_rtt_ms != null ? `${m.avg_smoothed_rtt_ms} ms` : (m.ha_connections ? 'HTTP/2 活跃' : '--');
  document.getElementById('tnProtoLive').textContent = `${m.protocol_detected || '--'} (配置: ${tn.protocol})`;
  document.getElementById('btnScanTn').disabled = !!tn.scanning;
  document.getElementById('btnScanAll').disabled = !!(eb.scanning || tn.scanning);

  document.querySelectorAll('#protoPills button').forEach(b=> b.classList.toggle('active', b.dataset.v===tn.protocol));
  document.querySelectorAll('#ipvPills button').forEach(b=> b.classList.toggle('active', b.dataset.v===tn.ip_version));

  const ebRows = eb.candidates || [];
  document.getElementById('ebTbody').innerHTML = ebRows.length ? ebRows.map(c=>{
    const isAct = c.ip === eb.active_ip;
    return `<tr>
      <td class="mono">${esc(c.ip)} ${isAct?'<span class="badge ok">当前</span>':''}</td>
      <td class="mono">${esc(c.colo)}</td>
      <td>${c.ok?'<span class="badge ok">200 OK</span>':`<span class="badge err">${esc(c.http_code||'ERR')}</span>`}</td>
      <td class="mono">${c.conn_ms} ms</td>
      <td class="mono">${c.ttfb_ms} ms</td>
      <td class="mono">${c.speed_mbps} MB/s</td>
      <td class="mono">${c.loss_pct}%</td>
      <td>${c.ok ? `<button class="sm ${isAct?'':'primary'}" onclick="selectEyeball('manual','${esc(c.ip)}')">${isAct?'已启用':'启用并锁定'}</button>` : '<span class="muted">不可用</span>'}</td>
    </tr>`;
  }).join('') : '<tr><td colspan="8" class="muted">尚未测速，点击上方「立即测速 (CloudflareST)」开始扫描</td></tr>';

  const tnRows = tn.candidates || [];
  const activeSet = new Set(edges);
  document.getElementById('tnTbody').innerHTML = tnRows.length ? tnRows.map(c=>{
    const isAct = activeSet.has(c.endpoint);
    return `<tr>
      <td><input type="checkbox" class="tn-chk" value="${esc(c.endpoint)}" ${isAct?'checked':''}></td>
      <td class="mono">${esc(c.region)}</td>
      <td class="mono">${esc(c.family)}</td>
      <td class="mono">${esc(c.endpoint)} ${isAct?'<span class="badge ok">当前</span>':''}</td>
      <td class="mono">${c.avg_ms} ms</td>
      <td class="mono">${c.min_ms} ms</td>
      <td class="mono">${c.jitter_ms} ms</td>
      <td class="mono">${c.loss_pct}%</td>
      <td><button class="sm" onclick="lockSingleEdge('${esc(c.endpoint)}')">单点锁定</button></td>
    </tr>`;
  }).join('') : '<tr><td colspan="9" class="muted">尚未扫描，点击「扫描 40 个回源节点」开始探测</td></tr>';

  const s = st.settings || {};
  if(!document.activeElement || document.activeElement.tagName !== 'INPUT'){
    document.getElementById('setEbInt').value = s.eyeball_interval_min ?? 120;
    document.getElementById('setTnInt').value = s.tunnel_interval_min ?? 30;
    document.getElementById('setTnThresh').value = s.tunnel_improve_threshold_ms ?? 15;
    document.getElementById('setTnCool').value = s.tunnel_cooldown_min ?? 30;
    document.getElementById('setTnDeg').value = s.tunnel_degraded_rtt_ms ?? 280;
    document.getElementById('setEbIpv').value = s.eyeball_ip_version ?? '4';
    document.getElementById('setSyncEnabled').checked = !!(s.dns_sync && s.dns_sync.enabled);
    document.getElementById('setWebhookUrl').value = (s.dns_sync && s.dns_sync.webhook_url) || '';
  }

  const hist = st.history || [];
  document.getElementById('historyList').innerHTML = hist.length ? hist.slice(0,30).map(h=>`
    <div class="hist-item">
      <span class="hist-time">${esc(h.time)}</span>
      <span class="badge ${h.ok?'ok':'err'}">${esc(h.category)}/${esc(h.action)}</span>
      <span>${esc(h.detail)}</span>
    </div>
  `).join('') : '<div class="muted">暂无操作记录</div>';

  renderActiveNodeBanner();
  scheduleNodeStatusPoll(!!(eb.scanning || tn.scanning));
}

async function loadStatus(showToast=false){
  const seq = SWITCH_SEQ;
  try{
    const {status, data} = await api('/api/status');
    if(seq !== SWITCH_SEQ) return;
    if(status === 200 && data && data.state){
      DATA = data;
      render();
      if(showToast) toast('状态已刷新');
    } else {
      const msg = (data && (data.diagnosis || data.error)) || `节点状态获取失败 (${status})`;
      document.getElementById('ebActiveIp').textContent = '节点暂不可达';
      document.getElementById('tnActiveEdges').innerHTML = `<span class="edge-chip muted">${esc(msg)}</span>`;
      if(showToast) toast(msg, true);
      scheduleNodeStatusPoll(false);
    }
  }catch(e){
    if(e.name !== 'AbortError'){
      if(showToast) toast('状态刷新失败', true);
      scheduleNodeStatusPoll(false);
    }
  }
}

async function triggerScan(target){
  try{
    toast(`已开始测速 (${target})，约需 10~40 秒...`);
    const {status, data} = await api('/api/scan', {method:'POST', body:JSON.stringify({target, sync:false, auto_switch:true})});
    if(status >= 400){
      toast((data && data.error) || '触发测速失败', true);
      return;
    }
    setTimeout(()=> loadStatus(false), 1200);
  }catch(e){
    if(e.name !== 'AbortError') toast('触发测速失败', true);
  }
}

async function selectEyeball(mode, ip=''){
  try{
    const {status, data} = await api('/api/eyeball/select', {method:'POST', body:JSON.stringify({mode, ip})});
    if(status===200 && data.ok){
      toast(mode==='auto' ? '访客端已恢复自动择优' : `已锁定访客端优选 IP: ${ip}`);
      await loadStatus(false);
      loadExport(CUR_EXP);
    } else {
      toast((data && data.error) || '操作失败', true);
    }
  }catch(e){
    if(e.name !== 'AbortError') toast('操作失败', true);
  }
}

async function lockCustomEyeball(){
  const ip = document.getElementById('customEbIp').value.trim();
  if(!ip) return toast('请输入 IP 地址', true);
  toast(`正在对 ${ip} 执行真实域名 200 验活...`);
  await selectEyeball('manual', ip);
}

async function selectTunnelMode(mode){
  try{
    toast('正在安全切换 Tunnel 并验证连通性（最多 15 秒）...');
    const {status, data} = await callMutatingApiWithOp('/api/tunnel/select', {mode});
    if(status===200 && data.ok){
      toast(`Tunnel 已切换至 [${mode}]`);
    } else {
      toast(data.rolled_back ? `切换失败已自动回滚: ${data.error}` : (data.error || '切换失败'), true);
    }
    await loadStatus(false);
  }catch(e){
    if(e.name !== 'AbortError') toast('切换失败', true);
  }
}

async function quickTunnelOpt(field, val){
  if(!DATA || !DATA.state) return toast('节点状态尚未加载', true);
  const tn = DATA.state.tunnel;
  const payload = {mode: tn.mode, edges: tn.active_edges, protocol: tn.protocol, ip_version: tn.ip_version};
  payload[field] = val;
  try{
    toast(`正在应用 ${field}=${val} 并验证回滚保护...`);
    const {status, data} = await callMutatingApiWithOp('/api/tunnel/select', payload);
    if(status===200 && data.ok){
      toast(`已生效: ${field}=${val}`);
    } else {
      toast(data.rolled_back ? `验证失败已自动回滚: ${data.error}` : (data.error || '切换失败'), true);
    }
    await loadStatus(false);
  }catch(e){
    if(e.name !== 'AbortError') toast('切换失败', true);
  }
}

async function lockSelectedTunnelEdges(){
  const checked = Array.from(document.querySelectorAll('.tn-chk:checked')).map(x=>x.value);
  if(!checked.length || checked.length > 4) return toast('请勾选 1 到 4 个回源节点', true);
  try{
    toast(`正在安全锁定 ${checked.length} 个 Tunnel Edge 节点...`);
    const {status, data} = await callMutatingApiWithOp('/api/tunnel/select', {mode:'manual', edges:checked});
    if(status===200 && data.ok){
      toast('Tunnel Edge 节点已锁定并验证通过');
    } else {
      toast(data.rolled_back ? `验证失败已自动回滚: ${data.error}` : (data.error || '锁定失败'), true);
    }
    await loadStatus(false);
  }catch(e){
    if(e.name !== 'AbortError') toast('锁定失败', true);
  }
}

async function lockSingleEdge(ep){
  try{
    toast(`正在安全锁定单节点 ${ep}...`);
    const {status, data} = await callMutatingApiWithOp('/api/tunnel/select', {mode:'manual', edges:[ep]});
    if(status===200 && data.ok){
      toast(`已锁定回源节点: ${ep}`);
    } else {
      toast(data.rolled_back ? `验证失败已自动回滚: ${data.error}` : (data.error || '锁定失败'), true);
    }
    await loadStatus(false);
  }catch(e){
    if(e.name !== 'AbortError') toast('锁定失败', true);
  }
}

async function loadExport(fmt){
  const seq = SWITCH_SEQ;
  CUR_EXP = fmt;
  document.querySelectorAll('#expPills button').forEach(b=> b.classList.toggle('active', b.dataset.f===fmt));
  try{
    const {status, data} = await api('/api/export/' + fmt);
    if(seq !== SWITCH_SEQ) return;
    if(status === 200){
      document.getElementById('exportPre').textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
    } else {
      document.getElementById('exportPre').textContent = (data && data.error) || '加载失败';
    }
  }catch(e){
    if(e.name !== 'AbortError') document.getElementById('exportPre').textContent = '加载失败';
  }
}

function copyExport(){
  navigator.clipboard.writeText(document.getElementById('exportPre').textContent);
  toast('已复制到剪贴板');
}

async function saveSettings(){
  const payload = {
    eyeball_interval_min: Number(document.getElementById('setEbInt').value),
    tunnel_interval_min: Number(document.getElementById('setTnInt').value),
    tunnel_improve_threshold_ms: Number(document.getElementById('setTnThresh').value),
    tunnel_cooldown_min: Number(document.getElementById('setTnCool').value),
    tunnel_degraded_rtt_ms: Number(document.getElementById('setTnDeg').value),
    eyeball_ip_version: document.getElementById('setEbIpv').value,
    dns_sync: {
      enabled: document.getElementById('setSyncEnabled').checked,
      provider: 'webhook',
      webhook_url: document.getElementById('setWebhookUrl').value.trim(),
    }
  };
  try{
    const {status, data} = await api('/api/settings', {method:'POST', body:JSON.stringify(payload)});
    if(status===200){ toast('策略已保存'); await loadStatus(false); }
    else { toast((data && data.error) || '保存失败', true); }
  }catch(e){
    if(e.name !== 'AbortError') toast('保存失败', true);
  }
}

async function loadRoutes(showToast=false){
  const seq = SWITCH_SEQ;
  try{
    const {status, data} = await api('/api/routes');
    if(seq !== SWITCH_SEQ) return;
    if(status === 200){
      ROUTES_DATA = data;
      renderRoutes();
      if(showToast) toast('路由列表已刷新');
    } else {
      document.getElementById('routesTbody').innerHTML = `<tr><td colspan="4" class="muted">${esc((data && data.error) || '加载失败')}</td></tr>`;
    }
  }catch(e){}
}

async function loadDiscovery(showToast=false){
  const seq = SWITCH_SEQ;
  try{
    const {status, data} = await api('/api/services/discover');
    if(seq !== SWITCH_SEQ) return;
    if(status === 200){
      DISC_DATA = data.services || [];
      renderDiscovery();
      if(showToast) toast(`已扫描到 ${DISC_DATA.length} 个本地服务端口`);
    }
  }catch(e){}
}

function renderRoutes(){
  if(!ROUTES_DATA) return;
  const bd = ROUTES_DATA.base_domain || 'example.com';
  document.getElementById('baseDomainSuffix').textContent = '.' + bd;
  document.getElementById('rawYmlPre').textContent = ROUTES_DATA.raw_yml || '';
  const rows = ROUTES_DATA.routes || [];
  document.getElementById('routesTbody').innerHTML = rows.length ? rows.map(r=>{
    const isHttp = r.service.startsWith('http://') || r.service.startsWith('https://');
    const hostCell = isHttp
      ? `<a class="link mono" href="https://${esc(r.hostname)}" target="_blank" rel="noopener">${esc(r.hostname)}</a>`
      : `<span class="mono">${esc(r.hostname)}</span>`;
    const flags = [];
    if(r.protected) flags.push('<span class="badge core">核心保护</span>');
    if(r.no_tls_verify) flags.push('<span class="badge warn">noTLSVerify</span>');
    if(r.http_host_header) flags.push(`<span class="badge">Host:${esc(r.http_host_header)}</span>`);
    const encHost = encodeURIComponent(r.hostname);
    return `<tr>
      <td>${hostCell}</td>
      <td class="mono">${esc(r.service)}</td>
      <td>${flags.join(' ') || '<span class="muted">默认</span>'}</td>
      <td>
        <button class="sm" onclick="editRoute('${encHost}')">编辑</button>
        <button class="sm warn" onclick="deleteRoute('${encHost}', ${r.protected?'true':'false'})">删除</button>
      </td>
    </tr>`;
  }).join('') : '<tr><td colspan="4" class="muted">暂无路由</td></tr>';
}

function setDiscFilter(f){
  DISC_FILTER = f;
  document.querySelectorAll('#discFilterPills button').forEach(b=> b.classList.toggle('active', b.dataset.f===f));
  renderDiscovery();
}

function renderDiscovery(){
  const q = (document.getElementById('discSearch').value || '').trim().toLowerCase();
  const filtered = DISC_DATA.filter(item=>{
    if(DISC_FILTER==='recommended' && item.category!=='recommended') return false;
    if(DISC_FILTER==='unexposed' && item.exposed_hostnames && item.exposed_hostnames.length) return false;
    if(DISC_FILTER==='exposed' && (!item.exposed_hostnames || !item.exposed_hostnames.length)) return false;
    if(q){
      const hay = `${item.name} ${item.image} ${item.port} ${item.description} ${(item.exposed_hostnames||[]).join(' ')}`.toLowerCase();
      if(!hay.includes(q)) return false;
    }
    return true;
  });
  const recCount = DISC_DATA.filter(x=>x.category==='recommended').length;
  document.getElementById('discSummary').textContent =
    `共发现 ${DISC_DATA.length} 个服务（推荐 ${recCount} 个）· 当前显示 ${filtered.length} 个 · 找不到也可直接在上方表单手写`;
  document.getElementById('discTbody').innerHTML = filtered.length ? filtered.map(item=>{
    const catBadge = item.category==='recommended'
      ? '<span class="badge ok">推荐</span>'
      : (item.category==='sensitive' ? '<span class="badge warn">敏感/建议鉴权</span>' : '<span class="badge">其他</span>');
    const exp = (item.exposed_hostnames && item.exposed_hostnames.length)
      ? item.exposed_hostnames.map(h=>`<span class="badge auto">${esc(h)}</span>`).join(' ')
      : '<span class="muted">未暴露</span>';
    return `<tr>
      <td><strong>${esc(item.name)}</strong><div class="sub">${esc(item.description)}</div></td>
      <td class="mono" style="max-width:210px;overflow:hidden;text-overflow:ellipsis" title="${esc(item.image)}">${esc(item.source==='host'?'宿主机':item.image)}</td>
      <td class="mono">${esc(item.service)}</td>
      <td>${catBadge}</td>
      <td>${exp}</td>
      <td><button class="sm primary" onclick="fillFromDiscovery('${encodeURIComponent(item.suggested_slug)}','${encodeURIComponent(item.service)}')">填入表单</button></td>
    </tr>`;
  }).join('') : '<tr><td colspan="6" class="muted">当前筛选条件下无匹配服务，可切换「全部(含敏感)」或直接在上方手写</td></tr>';
}

function fillFromDiscovery(slugEnc, svcEnc){
  const slug = decodeURIComponent(slugEnc);
  const svc = decodeURIComponent(svcEnc);
  document.getElementById('routeOrigHost').value = '';
  document.getElementById('routeFormTitle').textContent = '新增 Tunnel 路由（已从服务发现自动填入，可自由修改）';
  document.getElementById('routeHostInput').value = slug;
  document.getElementById('routeSvcInput').value = svc;
  document.getElementById('routeNoTls').checked = svc.startsWith('https://');
  document.getElementById('routeBindDns').checked = true;
  document.getElementById('routeOverwriteDns').checked = false;
  document.getElementById('routeHostHdr').value = '';
  document.getElementById('routeProbeResult').textContent = '';
  onRouteHostInput();
  document.getElementById('routeHostInput').focus();
  toast(`已填入 ${svc}，可修改子域名后点击「保存并热生效」`);
}

function editRoute(hostEnc){
  const host = decodeURIComponent(hostEnc);
  const r = (ROUTES_DATA && ROUTES_DATA.routes || []).find(x=>x.hostname===host);
  if(!r) return;
  const bd = (ROUTES_DATA && ROUTES_DATA.base_domain) || 'example.com';
  const prefix = host.endsWith('.'+bd) ? host.slice(0, -(bd.length+1)) : host;
  document.getElementById('routeOrigHost').value = host;
  document.getElementById('routeFormTitle').textContent = `编辑现有路由：${host}`;
  document.getElementById('routeHostInput').value = prefix;
  document.getElementById('routeSvcInput').value = r.service;
  document.getElementById('routeNoTls').checked = !!r.no_tls_verify;
  document.getElementById('routeHostHdr').value = r.http_host_header || '';
  document.getElementById('routeBindDns').checked = true;
  document.getElementById('routeOverwriteDns').checked = false;
  document.getElementById('routeProbeResult').textContent = '';
  onRouteHostInput();
  window.scrollTo({top: 0, behavior: 'smooth'});
}

function resetRouteForm(){
  document.getElementById('routeOrigHost').value = '';
  document.getElementById('routeFormTitle').textContent = '新增 / 手写 Tunnel 路由（Hostname ⇄ Service）';
  document.getElementById('routeHostInput').value = '';
  document.getElementById('routeSvcInput').value = '';
  document.getElementById('routeNoTls').checked = false;
  document.getElementById('routeBindDns').checked = true;
  document.getElementById('routeOverwriteDns').checked = false;
  document.getElementById('routeHostHdr').value = '';
  document.getElementById('routeHostHint').textContent = '';
  document.getElementById('routeProbeResult').textContent = '';
  document.getElementById('routeSaveStatus').textContent = '';
}

function onRouteHostInput(){
  const raw = (document.getElementById('routeHostInput').value || '').trim().toLowerCase();
  const bd = (ROUTES_DATA && ROUTES_DATA.base_domain) || (DATA && DATA.base_domain) || 'example.com';
  const hint = document.getElementById('routeHostHint');
  if(!raw){ hint.textContent = ''; return; }
  const full = raw.includes('.') ? raw : `${raw}.${bd}`;
  const sub = full.endsWith('.'+bd) ? full.slice(0, -(bd.length+1)) : '';
  if(sub.includes('.')){
    hint.style.color = 'var(--warn)';
    hint.textContent = `提醒：${full} 是多级子域，免费 Universal SSL 仅覆盖一级子域 *.${bd}`;
  } else {
    hint.style.color = 'var(--muted)';
    hint.textContent = `最终公网地址：https://${full}`;
  }
}

function onRouteSvcInput(){
  const v = (document.getElementById('routeSvcInput').value || '').trim().toLowerCase();
  if(v.startsWith('https://')) document.getElementById('routeNoTls').checked = true;
}

async function probeRouteService(){
  const svc = document.getElementById('routeSvcInput').value.trim();
  if(!svc) return toast('请先输入目标服务地址', true);
  const el = document.getElementById('routeProbeResult');
  el.style.color = 'var(--muted)';
  el.textContent = '正在探测本地连通性...';
  try{
    const {status, data} = await api('/api/routes/probe', {method:'POST', body:JSON.stringify({service:svc})});
    if(status===200 && data.ok){
      el.style.color = 'var(--ok)';
      const httpTxt = data.http_code != null ? ` · HTTP ${data.http_code}` : '';
      el.textContent = `✓ 可达：TCP ${data.tcp_ms}ms${httpTxt}`;
    } else {
      el.style.color = 'var(--err)';
      el.textContent = `✗ ${data.error || '探测失败'}`;
    }
  }catch(e){
    if(e.name !== 'AbortError'){
      el.style.color = 'var(--err)';
      el.textContent = '✗ 探测请求失败';
    }
  }
}

async function saveRoute(confirmProtected=false){
  const hostname = document.getElementById('routeHostInput').value.trim();
  const service = document.getElementById('routeSvcInput').value.trim();
  const orig_hostname = document.getElementById('routeOrigHost').value.trim();
  if(!hostname || !service) return toast('请填写子域名和目标服务地址', true);

  const btn = document.getElementById('btnSaveRoute');
  const st = document.getElementById('routeSaveStatus');
  btn.disabled = true;
  st.textContent = '正在校验语法、绑定 DNS 并安全重载 cloudflared（最多 15 秒）...';
  try{
    const {status, data} = await callMutatingApiWithOp('/api/routes/upsert', {
      hostname,
      service,
      orig_hostname,
      bind_dns: document.getElementById('routeBindDns').checked,
      overwrite_dns: document.getElementById('routeOverwriteDns').checked,
      no_tls_verify: document.getElementById('routeNoTls').checked,
      http_host_header: document.getElementById('routeHostHdr').value.trim(),
      confirm_protected: confirmProtected,
    });
    if(status===200 && data.ok){
      toast(`路由已生效：${data.hostname} → ${data.service}`);
      if(data.warning) toast(data.warning, true);
      resetRouteForm();
      await Promise.all([loadRoutes(false), loadDiscovery(false), loadStatus(false)]);
      loadExport(CUR_EXP);
    } else if(data && data.needs_confirm && !confirmProtected){
      if(confirm(`${data.error}\n\n确认要继续修改此核心保护路由吗？`)){
        btn.disabled = false;
        return await saveRoute(true);
      }
      st.textContent = '';
    } else {
      const msg = data.rolled_back ? `重载失败已自动回滚：${data.error}` : (data.error || '保存失败');
      toast(msg, true);
      st.textContent = msg;
    }
  }catch(e){
    if(e.name !== 'AbortError'){
      toast('保存路由失败', true);
      st.textContent = '保存路由失败';
    }
  } finally {
    btn.disabled = false;
  }
}

async function deleteRoute(hostEnc, isProtected){
  const host = decodeURIComponent(hostEnc);
  const msg = isProtected
    ? `警告：${host} 是核心保护路由，删除可能导致控制面板或 SSH 失联！\n\n确认要强制删除吗？`
    : `确定移除路由 ${host} 吗？（移除后公网立即返回 404，不影响 Cloudflare 其他记录）`;
  if(!confirm(msg)) return;
  toast(`正在移除 ${host} 并安全重载 cloudflared...`);
  try{
    const {status, data} = await callMutatingApiWithOp('/api/routes/delete', {
      hostname: host,
      confirm_protected: !!isProtected,
    });
    if(status===200 && data.ok){
      toast(`已移除路由：${host}`);
      await Promise.all([loadRoutes(false), loadDiscovery(false), loadStatus(false)]);
      loadExport(CUR_EXP);
    } else {
      toast(data.rolled_back ? `删除失败已自动回滚：${data.error}` : (data.error || '删除失败'), true);
    }
  }catch(e){
    if(e.name !== 'AbortError') toast('移除路由失败', true);
  }
}

// =========================================================================
// 节点管理模态框（Hub Nodes CRUD & 测试连接）
// =========================================================================

function getHubOrigin(){
  if(typeof window !== 'undefined' && window.location && window.location.origin && /^https?:\/\//i.test(window.location.origin)){
    return window.location.origin.replace(/\/+$/, '');
  }
  return 'https://cf-opt-oracle.fwqaaq.com';
}

function buildJoinCommands(hubOrigin){
  const hub = (hubOrigin || getHubOrigin()).replace(/\/+$/, '');
  return {
    unix: `bash scripts/join-hub.sh --hub ${hub} --node-id <节点ID> --name "<显示名称>" --domain <管理域名>`,
    win: `powershell -ExecutionPolicy Bypass -File scripts/join-hub.ps1 --hub ${hub} --node-id <节点ID> --name "<显示名称>" --domain <管理域名>`,
  };
}

function renderJoinGuideCommands(){
  const cmds = buildJoinCommands(getHubOrigin());
  const unixEl = document.getElementById('joinCmdUnix');
  const winEl = document.getElementById('joinCmdWin');
  if(unixEl) unixEl.textContent = cmds.unix;
  if(winEl) winEl.textContent = cmds.win;
}

function copyJoinCommand(kind){
  const el = document.getElementById(kind === 'win' ? 'joinCmdWin' : 'joinCmdUnix');
  if(!el) return;
  const txt = el.textContent || '';
  if(!txt) return;
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(() => toast('已复制一键接入命令'));
  } else {
    toast('当前浏览器不支持自动复制，请手动复制', true);
  }
}

function parseNodeImportJson(rawText){
  let text = String(rawText || '').trim();
  if(!text) throw new Error('请先粘贴节点 JSON');
  const fenceMatch = text.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  if(fenceMatch) text = fenceMatch[1].trim();
  let parsed;
  try{
    parsed = JSON.parse(text);
  }catch(e){
    throw new Error(`JSON 格式无效: ${e.message}`);
  }
  if(!parsed || typeof parsed !== 'object' || Array.isArray(parsed)){
    throw new Error('JSON 必须是对象格式');
  }
  const src = (parsed.node && typeof parsed.node === 'object' && !Array.isArray(parsed.node))
    ? parsed.node
    : parsed;
  const id = String(src.id || src.node_id || '').trim();
  if(!id) throw new Error('缺少必填字段 id（或 node_id）');
  if(!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(id)){
    throw new Error('节点 id 仅允许字母、数字、下划线和连字符，且以字母或数字开头');
  }
  const modeRaw = String(src.mode || 'remote').trim().toLowerCase();
  const mode = (modeRaw === 'local' || modeRaw === 'remote') ? modeRaw : 'remote';
  const public_url = String(src.public_url || '').trim().replace(/\/+$/, '');
  if(mode === 'remote' && !public_url){
    throw new Error('remote 节点缺少必填字段 public_url');
  }
  let mgmtHosts = [];
  if(Array.isArray(src.management_hosts)){
    mgmtHosts = src.management_hosts.map(x => String(x || '').trim()).filter(Boolean);
  } else if(typeof src.management_hosts === 'string'){
    mgmtHosts = src.management_hosts.split(',').map(x => x.trim()).filter(Boolean);
  }
  if(!mgmtHosts.length && public_url){
    try{
      const host = new URL(public_url).hostname;
      if(host) mgmtHosts = [host];
    }catch(_){}
  }
  return {
    id,
    name: String(src.name || id).trim() || id,
    mode,
    public_url,
    secret: src.secret !== undefined && src.secret !== null ? String(src.secret).trim() : '',
    management_hosts: mgmtHosts,
    cf_access_client_id: String(src.cf_access_client_id || '').trim(),
    cf_access_client_secret: src.cf_access_client_secret !== undefined && src.cf_access_client_secret !== null
      ? String(src.cf_access_client_secret).trim()
      : '',
    enabled: src.enabled !== false,
  };
}

function importNodeJsonFromInput(){
  const inputEl = document.getElementById('nodeJsonImportInput');
  const statusEl = document.getElementById('nodeJsonImportStatus');
  try{
    const node = parseNodeImportJson(inputEl ? inputEl.value : '');
    const existing = HUB_NODES.find(x => x.id === node.id);
    if(existing){
      editHubNode(node.id);
    } else {
      resetNodeForm();
      const idInput = document.getElementById('nodeIdInput');
      idInput.value = node.id;
      idInput.disabled = false;
    }
    document.getElementById('nodeNameInput').value = node.name;
    document.getElementById('nodeModeInput').value = node.mode;
    document.getElementById('nodeUrlInput').value = node.public_url;
    if(node.secret) document.getElementById('nodeSecretInput').value = node.secret;
    document.getElementById('nodeMgmtHostsInput').value = node.management_hosts.join(', ');
    if(node.cf_access_client_id) document.getElementById('nodeCfIdInput').value = node.cf_access_client_id;
    if(node.cf_access_client_secret) document.getElementById('nodeCfSecretInput').value = node.cf_access_client_secret;
    document.getElementById('nodeEnabledInput').checked = node.enabled;
    onNodeModeChange();
    if(statusEl){
      statusEl.textContent = `✓ 已导入节点 [${node.id}]${existing ? '（已匹配现有节点，保存将更新）' : ''}，请点击「🔌 测试连接」验证`;
      statusEl.style.color = 'var(--ok)';
    }
    toast(`已填充节点 [${node.id}] 表单，请测试连接后保存`);
  }catch(e){
    const msg = e && e.message ? e.message : '导入失败';
    if(statusEl){
      statusEl.textContent = `✗ ${msg}`;
      statusEl.style.color = 'var(--err)';
    }
    toast(msg, true);
  }
}

async function openNodeModal(nodeId=null){
  document.getElementById('nodeManageModal').classList.remove('hidden');
  renderJoinGuideCommands();
  await loadModalNodes();
  if(nodeId && HUB_NODES.some(n => n.id === nodeId)){
    editHubNode(nodeId);
  } else {
    resetNodeForm();
  }
}

function closeNodeModal(){
  document.getElementById('nodeManageModal').classList.add('hidden');
}

async function loadModalNodes(){
  try{
    const {status, data} = await api('/api/hub/nodes', {skipNodeResolve: true});
    if(status === 200 && data && data.ok){
      HUB_NODES = data.nodes || [];
      renderModalNodeList();
    }
  }catch(e){
    toast('获取节点列表失败', true);
  }
}

function renderModalNodeList(){
  const listEl = document.getElementById('modalNodeList');
  listEl.innerHTML = HUB_NODES.length ? HUB_NODES.map(n=>{
    const active = MODAL_EDIT_ID === n.id;
    return `<button type="button" class="modal-node-item ${active?'active':''}" onclick="editHubNode('${esc(n.id)}')">
      <span>${esc(n.name || n.id)}</span>
      <span class="badge">${esc(n.mode || 'remote')}</span>
    </button>`;
  }).join('') : '<div class="sub">暂无已注册节点</div>';
}

function resetNodeForm(){
  MODAL_EDIT_ID = null;
  renderJoinGuideCommands();
  const guideEl = document.getElementById('nodeJoinGuide');
  if(guideEl) guideEl.open = true;
  const impInput = document.getElementById('nodeJsonImportInput');
  const impStatus = document.getElementById('nodeJsonImportStatus');
  if(impInput) impInput.value = '';
  if(impStatus){
    impStatus.textContent = '支持脚本输出的节点 JSON 或末尾摘要 JSON';
    impStatus.style.color = '';
  }
  document.getElementById('nodeFormTitle').textContent = '新增节点';
  document.getElementById('nodeFormModeBadge').textContent = 'NEW';
  const idInput = document.getElementById('nodeIdInput');
  idInput.value = '';
  idInput.disabled = false;
  document.getElementById('nodeNameInput').value = '';
  document.getElementById('nodeModeInput').value = 'remote';
  document.getElementById('nodeUrlInput').value = '';
  document.getElementById('nodeSecretInput').value = '';
  document.getElementById('nodeSecretHint').textContent = '远端 Agent 必填；Hub 本机进程直调 (local) 可留空';
  document.getElementById('nodeMgmtHostsInput').value = '';
  document.getElementById('nodeCfIdInput').value = '';
  document.getElementById('nodeCfSecretInput').value = '';
  document.getElementById('nodeEnabledInput').checked = true;
  document.getElementById('btnDeleteNode').classList.add('hidden');
  document.getElementById('nodeTestResult').classList.add('hidden');
  renderModalNodeList();
  onNodeModeChange();
}

function editHubNode(id){
  const n = HUB_NODES.find(x => x.id === id);
  if(!n) return;
  MODAL_EDIT_ID = id;
  renderJoinGuideCommands();
  const guideEl = document.getElementById('nodeJoinGuide');
  if(guideEl) guideEl.open = false;
  document.getElementById('nodeFormTitle').textContent = `编辑节点：${n.name || n.id}`;
  document.getElementById('nodeFormModeBadge').textContent = (n.mode || 'remote').toUpperCase();
  const idInput = document.getElementById('nodeIdInput');
  idInput.value = n.id;
  idInput.disabled = true;
  document.getElementById('nodeNameInput').value = n.name || '';
  document.getElementById('nodeModeInput').value = n.mode || 'remote';
  document.getElementById('nodeUrlInput').value = n.public_url || '';
  document.getElementById('nodeSecretInput').value = '';
  document.getElementById('nodeSecretHint').textContent = n.has_secret
    ? '已保存 Secret（编辑留空则保留原值；如需更换请粘贴新值）'
    : '当前未设置 Secret';
  document.getElementById('nodeMgmtHostsInput').value = (n.management_hosts || []).join(', ');
  document.getElementById('nodeCfIdInput').value = n.cf_access_client_id || '';
  document.getElementById('nodeCfSecretInput').value = '';
  document.getElementById('nodeEnabledInput').checked = n.enabled !== false;
  document.getElementById('btnDeleteNode').classList.remove('hidden');
  document.getElementById('nodeTestResult').classList.add('hidden');
  renderModalNodeList();
  onNodeModeChange();
}

function onNodeModeChange(){
  const mode = document.getElementById('nodeModeInput').value;
  const urlEl = document.getElementById('nodeUrlInput');
  const secEl = document.getElementById('nodeSecretInput');
  if(mode === 'local'){
    urlEl.placeholder = '例如 https://cf-opt-oracle.example.com（可选展示用）';
    secEl.placeholder = 'local 模式可留空';
  } else {
    urlEl.placeholder = 'https://cf-opt-nas.example.com（必填）';
    secEl.placeholder = '粘贴节点 auth.env 中的 CF_OPT_HUB_SECRET';
  }
}

function collectNodeFormPayload(){
  const id = document.getElementById('nodeIdInput').value.trim();
  const name = document.getElementById('nodeNameInput').value.trim();
  const mode = document.getElementById('nodeModeInput').value;
  const public_url = document.getElementById('nodeUrlInput').value.trim();
  const secret = document.getElementById('nodeSecretInput').value.trim();
  const mgmtRaw = document.getElementById('nodeMgmtHostsInput').value;
  const management_hosts = mgmtRaw.split(',').map(x=>x.trim()).filter(Boolean);
  const cf_access_client_id = document.getElementById('nodeCfIdInput').value.trim();
  const cf_access_client_secret = document.getElementById('nodeCfSecretInput').value.trim();
  const enabled = document.getElementById('nodeEnabledInput').checked;

  const payload = {
    id,
    name: name || id,
    mode,
    public_url,
    management_hosts,
    cf_access_client_id,
    enabled,
  };
  if(secret || !MODAL_EDIT_ID) payload.secret = secret;
  if(cf_access_client_secret || !MODAL_EDIT_ID) payload.cf_access_client_secret = cf_access_client_secret;
  return payload;
}

async function testHubNode(){
  const payload = collectNodeFormPayload();
  if(!payload.id) return toast('请先填写节点 ID', true);
  const resEl = document.getElementById('nodeTestResult');
  const btn = document.getElementById('btnTestNode');
  btn.disabled = true;
  resEl.className = 'test-result';
  resEl.textContent = '正在执行握手签名与连通性测试...';
  try{
    const {status, data} = await api('/api/hub/nodes/test', {
      method: 'POST',
      body: JSON.stringify(payload),
      skipNodeResolve: true,
    });
    if(status === 200 && data && data.online){
      resEl.className = 'test-result ok';
      resEl.textContent = `✓ ${data.diagnosis || '连接与 HMAC 鉴权成功'} · RTT ${data.rtt_ms ?? '--'}ms · ${data.base_domain || ''} · 版本 v${data.app_version || '?'}${data.version_ok === false ? '（版本不一致）' : ''}`;
    } else {
      resEl.className = 'test-result err';
      resEl.textContent = `✗ ${(data && (data.diagnosis || data.error)) || `测试失败 (${status})`}`;
    }
  }catch(e){
    resEl.className = 'test-result err';
    resEl.textContent = '✗ 测试请求发送失败';
  } finally {
    btn.disabled = false;
  }
}

async function saveHubNode(){
  const payload = collectNodeFormPayload();
  if(!payload.id) return toast('请填写节点 ID', true);
  const btn = document.getElementById('btnSaveNode');
  btn.disabled = true;
  try{
    const {status, data} = await api('/api/hub/nodes/upsert', {
      method: 'POST',
      body: JSON.stringify(payload),
      skipNodeResolve: true,
    });
    if(status === 200 && data && data.ok){
      toast(`节点 [${payload.id}] 已保存`);
      await Promise.all([loadModalNodes(), loadHubOverview(false)]);
      editHubNode(payload.id);
    } else {
      toast((data && data.error) || '保存节点失败', true);
    }
  } finally {
    btn.disabled = false;
  }
}

async function deleteHubNode(){
  if(!MODAL_EDIT_ID) return;
  if(!confirm(`确认从 Hub 中删除节点 [${MODAL_EDIT_ID}] 吗？\n（仅移除 Hub 纳管配置，不会影响目标节点自身服务）`)) return;
  const targetId = MODAL_EDIT_ID;
  const {status, data} = await api('/api/hub/nodes/delete', {
    method: 'POST',
    body: JSON.stringify({id: targetId}),
    skipNodeResolve: true,
  });
  if(status === 200 && data && data.ok){
    toast(`已删除节点 [${targetId}]`);
    await Promise.all([loadModalNodes(), loadHubOverview(false)]);
    if(CURRENT_NODE === targetId){
      await switchNode(null);
    }
    resetNodeForm();
  } else {
    toast((data && data.error) || '删除节点失败', true);
  }
}

(async function init(){
  const r = await fetch('/api/auth/check', {credentials:'same-origin'});
  const d = await r.json();
  if(d.base_domain){
    document.getElementById('loginSubtitle').textContent = `Cloudflare Tunnel 双段优选与路由控制台（${d.base_domain}）`;
  }
  if(d.authenticated){
    showApp();
    await bootstrapAfterAuth();
  } else {
    showLogin();
  }
})();
