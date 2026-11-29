let DATA = null;
let ROUTES_DATA = null;
let DISC_DATA = [];
let DISC_FILTER = 'recommended';
let CUR_EXP = 'clash';
let POLL_TIMER = null;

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

async function api(url, opts={}){
  const res = await fetch(url, {headers:{'Content-Type':'application/json'}, credentials:'same-origin', ...opts});
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  if(res.status === 401){ showLogin(); throw new Error('未登录'); }
  return {status: res.status, data};
}

function showLogin(){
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
    await loadStatus();
    loadRoutes(false);
    loadDiscovery(false);
    loadExport(CUR_EXP);
  } else {
    document.getElementById('loginErr').textContent = '密码错误，请重试';
  }
});

async function logout(){
  await fetch('/api/logout', {method:'POST'});
  showLogin();
}

function fmtTs(ts){
  if(!ts) return '尚未测速';
  return new Date(ts*1000).toLocaleString('zh-CN', {hour12:false});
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
    `隧道: ${DATA.tunnel_name || 'tunnel'} · 模式: ${rtLabel} · 受管域名: ${DATA.managed_hosts.join(', ')} · 内置优选 DNS: ${DATA.lan_ip}:${DATA.dns_port}`;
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
  if(document.activeElement.tagName !== 'INPUT'){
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

  if(eb.scanning || tn.scanning){
    clearTimeout(POLL_TIMER);
    POLL_TIMER = setTimeout(()=> loadStatus(false), 3000);
  }
}

async function loadStatus(showToast=false){
  try{
    const {data} = await api('/api/status');
    DATA = data;
    render();
    if(showToast) toast('状态已刷新');
  }catch(e){}
}

async function triggerScan(target){
  toast(`已开始测速 (${target})，约需 10~40 秒...`);
  await api('/api/scan', {method:'POST', body:JSON.stringify({target, sync:false, auto_switch:true})});
  setTimeout(()=> loadStatus(false), 1200);
}

async function selectEyeball(mode, ip=''){
  const {status, data} = await api('/api/eyeball/select', {method:'POST', body:JSON.stringify({mode, ip})});
  if(status===200 && data.ok){
    toast(mode==='auto' ? '访客端已恢复自动择优' : `已锁定访客端优选 IP: ${ip}`);
    await loadStatus(false);
    loadExport(CUR_EXP);
  } else {
    toast(data.error || '操作失败', true);
  }
}

async function lockCustomEyeball(){
  const ip = document.getElementById('customEbIp').value.trim();
  if(!ip) return toast('请输入 IP 地址', true);
  toast(`正在对 ${ip} 执行真实域名 200 验活...`);
  await selectEyeball('manual', ip);
}

async function selectTunnelMode(mode){
  toast('正在安全切换 Tunnel 并验证连通性（最多 15 秒）...');
  const {status, data} = await api('/api/tunnel/select', {method:'POST', body:JSON.stringify({mode})});
  if(status===200 && data.ok){
    toast(`Tunnel 已切换至 [${mode}]`);
  } else {
    toast(data.rolled_back ? `切换失败已自动回滚: ${data.error}` : (data.error || '切换失败'), true);
  }
  await loadStatus(false);
}

async function quickTunnelOpt(field, val){
  const tn = DATA.state.tunnel;
  const payload = {mode: tn.mode, edges: tn.active_edges, protocol: tn.protocol, ip_version: tn.ip_version};
  payload[field] = val;
  toast(`正在应用 ${field}=${val} 并验证回滚保护...`);
  const {status, data} = await api('/api/tunnel/select', {method:'POST', body:JSON.stringify(payload)});
  if(status===200 && data.ok){
    toast(`已生效: ${field}=${val}`);
  } else {
    toast(data.rolled_back ? `验证失败已自动回滚: ${data.error}` : (data.error || '切换失败'), true);
  }
  await loadStatus(false);
}

async function lockSelectedTunnelEdges(){
  const checked = Array.from(document.querySelectorAll('.tn-chk:checked')).map(x=>x.value);
  if(!checked.length || checked.length > 4) return toast('请勾选 1 到 4 个回源节点', true);
  toast(`正在安全锁定 ${checked.length} 个 Tunnel Edge 节点...`);
  const {status, data} = await api('/api/tunnel/select', {method:'POST', body:JSON.stringify({mode:'manual', edges:checked})});
  if(status===200 && data.ok){
    toast('Tunnel Edge 节点已锁定并验证通过');
  } else {
    toast(data.rolled_back ? `验证失败已自动回滚: ${data.error}` : (data.error || '锁定失败'), true);
  }
  await loadStatus(false);
}

async function lockSingleEdge(ep){
  toast(`正在安全锁定单节点 ${ep}...`);
  const {status, data} = await api('/api/tunnel/select', {method:'POST', body:JSON.stringify({mode:'manual', edges:[ep]})});
  if(status===200 && data.ok){
    toast(`已锁定回源节点: ${ep}`);
  } else {
    toast(data.rolled_back ? `验证失败已自动回滚: ${data.error}` : (data.error || '锁定失败'), true);
  }
  await loadStatus(false);
}

async function loadExport(fmt){
  CUR_EXP = fmt;
  document.querySelectorAll('#expPills button').forEach(b=> b.classList.toggle('active', b.dataset.f===fmt));
  const {data} = await api('/api/export/' + fmt);
  document.getElementById('exportPre').textContent = data;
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
  const {status} = await api('/api/settings', {method:'POST', body:JSON.stringify(payload)});
  if(status===200){ toast('策略已保存'); await loadStatus(false); }
}

async function loadRoutes(showToast=false){
  try{
    const {data} = await api('/api/routes');
    ROUTES_DATA = data;
    renderRoutes();
    if(showToast) toast('路由列表已刷新');
  }catch(e){}
}

async function loadDiscovery(showToast=false){
  try{
    const {data} = await api('/api/services/discover');
    DISC_DATA = data.services || [];
    renderDiscovery();
    if(showToast) toast(`已扫描到 ${DISC_DATA.length} 个本地服务端口`);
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
  const {status, data} = await api('/api/routes/probe', {method:'POST', body:JSON.stringify({service:svc})});
  if(status===200 && data.ok){
    el.style.color = 'var(--ok)';
    const httpTxt = data.http_code != null ? ` · HTTP ${data.http_code}` : '';
    el.textContent = `✓ 可达：TCP ${data.tcp_ms}ms${httpTxt}`;
  } else {
    el.style.color = 'var(--err)';
    el.textContent = `✗ ${data.error || '探测失败'}`;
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
    const {status, data} = await api('/api/routes/upsert', {
      method:'POST',
      body:JSON.stringify({
        hostname,
        service,
        orig_hostname,
        bind_dns: document.getElementById('routeBindDns').checked,
        overwrite_dns: document.getElementById('routeOverwriteDns').checked,
        no_tls_verify: document.getElementById('routeNoTls').checked,
        http_host_header: document.getElementById('routeHostHdr').value.trim(),
        confirm_protected: confirmProtected,
      })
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
    } else {
      const msg = data.rolled_back ? `重载失败已自动回滚：${data.error}` : (data.error || '保存失败');
      toast(msg, true);
      st.textContent = msg;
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
  const {status, data} = await api('/api/routes/delete', {
    method:'POST',
    body:JSON.stringify({hostname:host, confirm_protected: !!isProtected})
  });
  if(status===200 && data.ok){
    toast(`已移除路由：${host}`);
    await Promise.all([loadRoutes(false), loadDiscovery(false), loadStatus(false)]);
    loadExport(CUR_EXP);
  } else {
    toast(data.rolled_back ? `删除失败已自动回滚：${data.error}` : (data.error || '删除失败'), true);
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
    await loadStatus(false);
    loadRoutes(false);
    loadDiscovery(false);
    loadExport(CUR_EXP);
  } else {
    showLogin();
  }
})();
