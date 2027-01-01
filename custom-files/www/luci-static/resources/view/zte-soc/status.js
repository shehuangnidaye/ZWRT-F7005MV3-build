'use strict';
'require view';
'require poll';
'require rpc';

/*
 * ZWRT ZX279133 SoC forwarding status dashboard.
 * Visual layout follows the open-source luci-app-airoha-npu (Apache-2.0) live
 * status console, but every metric comes from ZTE NNP / sysfs / proc nodes.
 * Strictly read-only: no netfilter hook, no devmem write, no traffic hijack.
 */

var callStatus = rpc.declare({
	object: 'luci.zte-soc',
	method: 'get_status',
	params: []
});

var MAX_POINTS = 60;

function esc(s) {
	return String(s == null ? '' : s)
		.replace(/&/g, '&amp;').replace(/</g, '&lt;')
		.replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function num(v, d) {
	var n = Number(v);
	return isFinite(n) ? n : (d || 0);
}

function fmtRate(mbps) {
	var v = Math.max(0, num(mbps));
	if (v >= 1000) return (v / 1000).toFixed(2) + ' Gbps';
	if (v >= 1) return v.toFixed(1) + ' Mbps';
	return (v * 1000).toFixed(0) + ' Kbps';
}

function fmtPct(p) {
	return p == null ? '—' : num(p).toFixed(1) + '%';
}

function extractInt(text, re) {
	var m = String(text || '').match(re);
	return m ? num(m[1]) : null;
}

function findPort(ports, name) {
	for (var i = 0; i < ports.length; i++)
		if (ports[i].name === name) return ports[i];
	return null;
}

function wanPort(data) {
	var p = findPort(data.ports, data.wan_dev);
	if (p) return p;
	for (var i = 0; i < data.ports.length; i++) {
		if (data.ports[i].role === 'wan') return data.ports[i];
	}
	return findPort(data.ports, 'pon0') || data.ports[0] || null;
}

/* Extract first integer after a key in arbitrary debugfs text */
function kv(text, key) {
	var re = new RegExp('(?:^|[^a-zA-Z0-9_])' + key + '[^0-9-]{0,24}(-?[0-9]+)', 'i');
	return extractInt(text, re);
}

/* Compute per-poll deltas from monotonic byte/packet/tick counters */
function derive(data, prev) {
	var out = {
		total_bps: 0,
		wan_down_bps: 0,
		wan_up_bps: 0,
		kpps: 0,
		sirq_pct: null,
		offload_pct: null,
		bound: null,
		total_flows: null,
		bmu_free: null,
		buf_pct: null,
		port_rates: {},
		drops: num(data.cpu && data.cpu.drops)
	};

	var nnp = data.nnp || {};
	var ft = String(nnp.ft_stats || '');
	var st = String(nnp.status || '');
	var tm = String(nnp.tm || '');
	var ftsum = String(data.flowtable || '');

	out.bound = kv(ft, 'bound') || kv(ftsum, 'hw_flows') || kv(st, 'bound');
	out.total_flows = kv(ft, 'total') || kv(ftsum, 'total') || kv(st, 'total');
	var hwPkts = kv(ft, 'hw_pkts') || kv(ft, 'offload_pkts') || kv(st, 'hw_pkts');
	var swPkts = kv(ft, 'sw_pkts') || kv(ft, 'cpu_pkts') || kv(st, 'sw_pkts');
	if (hwPkts != null && swPkts != null && (hwPkts + swPkts) > 0)
		out.offload_pct = 100 * hwPkts / (hwPkts + swPkts);
	else if (out.bound != null && out.total_flows != null && out.total_flows > 0)
		out.offload_pct = 100 * out.bound / out.total_flows;

	out.bmu_free = kv(tm, 'bmu_free') || kv(st, 'bmu_free');
	var bmuTotal = kv(tm, 'bmu_total') || kv(st, 'bmu_total');
	if (out.bmu_free != null && bmuTotal && bmuTotal > 0)
		out.buf_pct = 100 * (1 - out.bmu_free / bmuTotal);

	if (!prev || !prev.ports || !prev.ts_ms) return out;
	var dt = (num(data.ts_ms) - num(prev.ts_ms)) / 1000;
	if (dt <= 0 || dt > 120) return out;

	var cur = (data.ports || []), old = prev.ports;
	var sumBytes = 0, sumPkts = 0;
	cur.forEach(function(p) {
		var q = null;
		for (var i = 0; i < old.length; i++)
			if (old[i].name === p.name) { q = old[i]; break; }
		if (!q) return;
		var rb = Math.max(0, num(p.rx_bytes) - num(q.rx_bytes));
		var tb = Math.max(0, num(p.tx_bytes) - num(q.tx_bytes));
		var rp = Math.max(0, num(p.rx_packets) - num(q.rx_packets));
		var tp = Math.max(0, num(p.tx_packets) - num(q.tx_packets));
		var rBps = rb * 8 / dt, tBps = tb * 8 / dt;
		out.port_rates[p.name] = {
			down: rBps / 1e6,
			up: tBps / 1e6,
			kpps: (rp + tp) / dt / 1000,
			drops: num(p.rx_dropped) + num(p.tx_dropped)
		};
		if (p.role === 'wan' || p.name === data.wan_dev || p.name === 'pon0') {
			out.wan_down_bps = rBps;
			out.wan_up_bps = tBps;
		}
		/* Count only WAN + LAN egress once to approximate aggregate throughput */
		if (p.role === 'wan' || p.role === 'pon' || p.role === 'lan') {
			sumBytes += (p.role === 'wan' || p.role === 'pon') ? (rb + tb) : tb;
			sumPkts += (p.role === 'wan' || p.role === 'pon') ? (rp + tp) : tp;
		}
	});
	out.total_bps = (out.wan_down_bps + out.wan_up_bps) > 0
		? (out.wan_down_bps + out.wan_up_bps) : sumBytes * 8 / dt;
	out.kpps = sumPkts / dt / 1000;

	var c = data.cpu || {}, oc = prev.cpu || {};
	var ds = num(c.sirq_ticks) - num(oc.sirq_ticks);
	var dticks = num(c.total_ticks) - num(oc.total_ticks);
	if (dticks > 0) out.sirq_pct = Math.max(0, 100 * ds / dticks);
	return out;
}

function clientsOf(data) {
	var wifiMap = {};
	(data.wifi || []).forEach(function(w) {
		wifiMap[String(w.mac || '').toUpperCase()] = w;
	});
	var list = (data.leases || []).map(function(l) {
		var w = wifiMap[String(l.mac || '').toUpperCase()];
		return {
			mac: l.mac, ip: l.ip, name: l.name,
			ifname: w ? w.ifname : _('有线'),
			signal: w ? w.signal : '-',
			wifi: !!w
		};
	});
	(data.wifi || []).forEach(function(w) {
		if (wifiMap[String(w.mac || '').toUpperCase()]) return;
		list.push({
			mac: w.mac, ip: '-', name: w.mac,
			ifname: w.ifname, signal: w.signal, wifi: true
		});
	});
	return list;
}

/* CSS-scoped styling, compatible with Argon / Bootstrap / Material */
var STYLE = [
	'.zsoc-root{--zb:var(--surface-color,var(--background-color-high,#fff));--zs:var(--surface-inset,var(--surface-muted,#f8fafc));',
	'--zbd:var(--border-color,#cbd5e1);--zfg:var(--text-color,#1e293b);--zm:var(--muted-text,#64748b);',
	'--zok:#16a34a;--zwn:#d97706;--zerr:#dc2626;--zp:#9333ea;',
	'display:flex;flex-direction:column;gap:12px;min-width:0;box-sizing:border-box;color:var(--zfg)}',
	'.zsoc-hdr{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;',
	'padding:10px 14px;background:var(--zs);border:1px solid var(--zbd);border-radius:8px}',
	'.zsoc-hdr h2{margin:0;font-size:17px;font-weight:700}',
	'.zsoc-btns{display:flex;gap:6px;align-items:center}',
	'.zsoc-btn{cursor:pointer;padding:4px 10px;font-size:12px;border:1px solid var(--zbd);',
	'border-radius:5px;background:var(--zb);color:var(--zfg)}',
	'.zsoc-btn.on{background:var(--zok);color:#fff;border-color:var(--zok)}',
	'.zsoc-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px}',
	'.zsoc-card{background:var(--zb);border:1px solid var(--zbd);border-radius:8px;padding:12px 14px;min-width:0}',
	'.zsoc-ct{display:flex;align-items:center;justify-content:space-between;gap:6px;font-size:12px;color:var(--zm)}',
	'.zsoc-cv{font-size:22px;font-weight:700;margin:6px 0 4px;line-height:1.2}',
	'.zsoc-cs{font-size:11px;color:var(--zm);line-height:1.5}',
	'.zsoc-pill{font-size:11px;font-weight:700;padding:2px 7px;border-radius:10px;background:#dcfce7;color:#15803d}',
	'.zsoc-bar{height:5px;border-radius:3px;background:var(--zbd);margin-top:8px;overflow:hidden}',
	'.zsoc-bar>i{display:block;height:100%;background:var(--zok);transition:width .4s}',
	'.zsoc-sec{background:var(--zb);border:1px solid var(--zbd);border-radius:8px;padding:12px 14px;min-width:0}',
	'.zsoc-sech{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:8px}',
	'.zsoc-sech h3{margin:0;font-size:14px;font-weight:700}',
	'.zsoc-hint{font-size:11px;color:var(--zm)}',
	'.zsoc-tabs{display:flex;gap:4px}',
	'.zsoc-svg{overflow:auto;border:1px solid var(--zbd);border-radius:6px;background:var(--zs);padding:6px}',
	'.zsoc-svg svg{display:block}',
	'.zsoc-flow{fill:none;stroke:#16a34a;stroke-width:2.2;stroke-dasharray:7 5;animation:zsocMove 1.1s linear infinite}',
	'.zsoc-flow.cpu{stroke:#d97706;stroke-width:1.8;animation-duration:2.2s}',
	'.zsoc-flow.wifi{stroke:#9333ea;animation-duration:1.4s}',
	'.zsoc-flow.dim{opacity:.12;animation:none}',
	'.zsoc-flow.hi{stroke-width:3.6;opacity:1}',
	'@keyframes zsocMove{to{stroke-dashoffset:-24}}',
	'.zsoc-node{cursor:pointer}',
	'.zsoc-node:hover rect{filter:brightness(.96)}',
	'.zsoc-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}',
	'.zsoc-mini{background:var(--zs);border:1px solid var(--zbd);border-radius:6px;padding:9px 10px;font-size:12px}',
	'.zsoc-mini b{display:block;font-size:13px;margin-bottom:5px}',
	'.zsoc-mini .bad{color:var(--zerr);font-weight:700}',
	'.zsoc-tbl{width:100%;border-collapse:collapse;font-size:12px}',
	'.zsoc-tbl th,.zsoc-tbl td{padding:6px 8px;border-bottom:1px solid var(--zbd);text-align:left;white-space:nowrap}',
	'.zsoc-tbl th{color:var(--zm);font-weight:600}',
	'.zsoc-pre{font-family:monospace;font-size:11px;white-space:pre-wrap;word-break:break-all;',
	'max-height:180px;overflow:auto;background:var(--zs);border:1px solid var(--zbd);border-radius:6px;padding:8px}',
	'@media(max-width:768px){.zsoc-kpis{grid-template-columns:1fr}.zsoc-tbl{font-size:11px}}'
].join('');

return View.extend({
	title: _('SoC 转发状态'),

	load: function() {
		return callStatus();
	},

	render: function(data) {
		var self = this;
		data = data || {};
		self.prev = null;
		self.mode = 'clients';
		self.trendMode = 'rate';
		self.trend = [];
		self.paused = false;
		self.selectedClient = null;
		self.lastData = data;

		var hdr = E('div', { 'class': 'zsoc-hdr' }, [
			E('h2', {}, _('SoC Status · ZX279133 · F7005MV3')),
			E('div', { 'class': 'zsoc-btns' }, [
				E('button', { 'class': 'zsoc-btn on', 'id': 'zsoc-refresh' }, _('刷新')),
				E('button', { 'class': 'zsoc-btn', 'id': 'zsoc-pause' }, _('暂停'))
			])
		]);
		var kpis = E('div', { 'class': 'zsoc-kpis' });
		var sankey = E('div', { 'class': 'zsoc-svg' });
		var modeBtns = E('div', { 'class': 'zsoc-tabs' }, [
			E('button', { 'class': 'zsoc-btn on', 'data-mode': 'clients' }, _('终端流量走向')),
			E('button', { 'class': 'zsoc-btn', 'data-mode': 'chip' }, _('芯片端口视图'))
		]);
		var secPath = E('div', { 'class': 'zsoc-sec' }, [
			E('div', { 'class': 'zsoc-sech' }, [
				E('h3', {}, _('实时转发通路')),
				modeBtns
			]),
			sankey,
			E('div', { 'class': 'zsoc-hint', 'style': 'margin-top:6px' },
				_('只读遥测：sysfs / debugfs / proc，不改防火墙、不劫持流量，NPU 硬件加速全程生效'))
		]);
		var trendBtns = E('div', { 'class': 'zsoc-tabs' }, [
			E('button', { 'class': 'zsoc-btn on', 'data-trend': 'rate' }, _('吞吐 (Mbps)')),
			E('button', { 'class': 'zsoc-btn', 'data-trend': 'kpps' }, _('包速率 (Kpps)')),
			E('button', { 'class': 'zsoc-btn', 'data-trend': 'buf' }, _('缓冲水位 (%)'))
		]);
		var trend = E('div', { 'class': 'zsoc-svg' });
		var secTrend = E('div', { 'class': 'zsoc-sec' }, [
			E('div', { 'class': 'zsoc-sech' }, [ E('h3', {}, _('实时转发趋势')), trendBtns ]),
			trend
		]);
		var portGrid = E('div', { 'class': 'zsoc-grid' });
		var bandGrid = E('div', { 'class': 'zsoc-grid' });
		var secPorts = E('div', { 'class': 'zsoc-sec' }, [
			E('div', { 'class': 'zsoc-sech' }, [
				E('h3', {}, _('端口速率与丢包')),
				E('span', { 'class': 'zsoc-hint' }, _('5 秒采样差值 · 丢包为累计值'))
			]),
			portGrid,
			E('h3', { 'style': 'margin:12px 0 8px;font-size:13px' }, _('Wi-Fi 频段 · WED / NPU 卸载')),
			bandGrid
		]);
		var clientTbl = E('div', {});
		var secClients = E('div', { 'class': 'zsoc-sec' }, [
			E('div', { 'class': 'zsoc-sech' }, [ E('h3', {}, _('终端实时流量')) ]),
			clientTbl
		]);
		var raw = E('pre', { 'class': 'zsoc-pre' });
		var secRaw = E('div', { 'class': 'zsoc-sec' }, [
			E('div', { 'class': 'zsoc-sech' }, [ E('h3', {}, _('NNP 核心状态 (debugfs)')) ]),
			raw
		]);

		self.el = {
			kpis: kpis, sankey: sankey, trend: trend, portGrid: portGrid,
			bandGrid: bandGrid, clientTbl: clientTbl, raw: raw,
			refreshBtn: hdr.querySelector('#zsoc-refresh'),
			pauseBtn: hdr.querySelector('#zsoc-pause')
		};

		modeBtns.addEventListener('click', function(ev) {
			var b = ev.target.closest('button[data-mode]');
			if (!b) return;
			self.mode = b.getAttribute('data-mode');
			modeBtns.querySelectorAll('button').forEach(function(x) {
				x.classList.toggle('on', x === b);
			});
			self.paint();
		});
		trendBtns.addEventListener('click', function(ev) {
			var b = ev.target.closest('button[data-trend]');
			if (!b) return;
			self.trendMode = b.getAttribute('data-trend');
			trendBtns.querySelectorAll('button').forEach(function(x) {
				x.classList.toggle('on', x === b);
			});
			self.paintTrend();
		});
		self.el.refreshBtn.addEventListener('click', function() {
			callStatus().then(function(res) { self.apply(res || {}); });
		});
		self.el.pauseBtn.addEventListener('click', function() {
			self.paused = !self.paused;
			self.el.pauseBtn.classList.toggle('on', self.paused);
			self.el.pauseBtn.textContent = self.paused ? _('继续') : _('暂停');
		});

		var root = E('div', { 'class': 'zsoc-root' }, [
			E('style', {}, STYLE), hdr, kpis, secPath, secTrend,
			secPorts, secClients, secRaw
		]);

		self.apply = function(res) {
			var d = derive(res, self.prev);
			self.prev = res;
			self.lastData = res;
			self.lastDerived = d;
			self.trend.push({
				rate: d.total_bps / 1e6,
				kpps: d.kpps,
				buf: d.buf_pct == null ? 0 : d.buf_pct
			});
			if (self.trend.length > MAX_POINTS) self.trend.shift();
			self.paint();
		};

		self.paint = function() {
			self.paintKpis();
			self.paintSankey();
			self.paintTrend();
			self.paintPorts();
			self.paintClients();
			self.paintRaw();
		};

		self.apply(data);
		poll.add(function() {
			if (self.paused || !document.getElementById('zte-soc-root')) return Promise.resolve(null);
			return callStatus().then(function(res) { self.apply(res || {}); });
		}, 5);

		root.id = 'zte-soc-root';
		return root;
	},

	paintKpis: function() {
		var d = this.lastDerived || {}, data = this.lastData || {};
		var cpu = data.cpu || {};
		var pct = d.offload_pct;
		var box = function(title, value, sub, badge, p) {
			var bar = p == null ? '' : '<div class="zsoc-bar"><i style="width:' +
				Math.min(100, Math.max(0, p)).toFixed(1) + '%"></i></div>';
			return '<div class="zsoc-card"><div class="zsoc-ct"><span>' + esc(title) + '</span>' +
				(badge ? '<span class="zsoc-pill">' + esc(badge) + '</span>' : '') + '</div>' +
				'<div class="zsoc-cv">' + esc(value) + '</div>' +
				'<div class="zsoc-cs">' + esc(sub) + '</div>' + bar + '</div>';
		};
		var wn = wanPort(data);
		var wanName = wn ? wn.name : '-';
		var hw = pct == null ? _('N/A') : fmtPct(pct);
		this.el.kpis.innerHTML = [
			box(_('总吞吐 / 卸载率'), fmtRate(d.total_bps / 1e6),
				_('硬件 %s · 外网 %s · 上行 %s').format(hw,
					fmtRate(d.wan_down_bps / 1e6), fmtRate(d.wan_up_bps / 1e6)),
				pct == null ? '' : fmtPct(pct), pct),
			box(_('NNP / PPE 引擎'),
				(d.bound == null ? '—' : String(d.bound)) + _(' 已绑定'),
				_('总流 %s · NNP %s · PON %s').format(
					d.total_flows == null ? '—' : String(d.total_flows),
					(data.nnp && data.nnp.loaded) ? _('已加载') : _('未加载'),
					(data.pon && data.pon.action) || '-'),
				(data.nnp && data.nnp.loaded) ? _('硬件') : '', null),
			box(_('BMU / 缓冲水位'),
				d.buf_pct == null ? '—' : fmtPct(d.buf_pct),
				_('bmu_free %s · 端口丢包 %s').format(
					d.bmu_free == null ? '—' : String(d.bmu_free), String(d.drops)),
				null, d.buf_pct),
			box(_('CPU 软中断'), fmtPct(d.sirq_pct),
				_('%s MHz · %s°C · %s 核 · 丢包 %s').format(
					cpu.freq_mhz || '-', cpu.temp_c || '-',
					cpu.cores || '-', String(d.drops)),
				d.sirq_pct == null ? '' : fmtPct(d.sirq_pct), d.sirq_pct)
		].join('');
	},

	paintSankey: function() {
		var self = this, d = this.lastDerived || {}, data = this.lastData || {};
		var clients = clientsOf(data);
		var W = 960, H = 360;
		var hwPct = d.offload_pct;
		var fastMbps = (d.total_bps / 1e6) * (hwPct == null ? 0.95 : hwPct / 100);
		var cpuMbps = Math.max(0, (d.total_bps / 1e6) - fastMbps);
		var sirq = d.sirq_pct == null ? 0 : d.sirq_pct;
		var wan = wanPort(data);
		var wanLabel = wan ? wan.name : (data.wan_dev || 'pon0');
		var downMbps = d.wan_down_bps / 1e6, upMbps = d.wan_up_bps / 1e6;
		var html = '<svg viewBox="0 0 ' + W + ' ' + H + '" width="100%" style="min-width:720px;height:360px">';

		var node = function(x, y, w, h, title, sub, fill, stroke, key, cls) {
			var hi = self.selectedClient && (key === self.selectedClient || key === '*');
			var dim = self.selectedClient && !hi;
			return '<g class="zsoc-node' + (dim ? ' dim' : '') + '" data-key="' + esc(key || '') + '">' +
				'<rect x="' + x + '" y="' + y + '" width="' + w + '" height="' + h + '" rx="8" ' +
				'fill="' + fill + '" stroke="' + stroke + '" stroke-width="' + (hi ? 2.5 : 1.2) + '"/>' +
				'<text x="' + (x + 10) + '" y="' + (y + 20) + '" font-size="12" font-weight="700" fill="#263238">' +
				esc(title) + '</text>' +
				'<text x="' + (x + 10) + '" y="' + (y + 38) + '" font-size="10" fill="#546e7a">' +
				esc(sub) + '</text></g>';
		};
		var link = function(x1, y1, x2, y2, cls, key) {
			var mx = (x1 + x2) / 2;
			var hi = self.selectedClient && (key === self.selectedClient || key === '*');
			var dim = self.selectedClient && !hi;
			return '<path class="zsoc-flow ' + (cls || '') + (hi ? ' hi' : '') + (dim ? ' dim' : '') +
				'" d="M' + x1 + ' ' + y1 + ' C' + mx + ' ' + y1 + ' ' + mx + ' ' + y2 + ' ' + x2 + ' ' + y2 + '"/>';
		};

		if (self.mode === 'chip') {
			/* Chip port view: PON / LAN / Wi-Fi -> NNP PPU / BMU / CPU -> queues */
			var ports = (data.ports || []).filter(function(p) { return p.role !== 'other'; }).slice(0, 6);
			var leftY = [], step = 210 / Math.max(ports.length, 1);
			ports.forEach(function(p, i) {
				var y = 60 + i * step;
				var r = d.port_rates[p.name] || { down: 0, up: 0, drops: 0 };
				leftY.push({ p: p, y: y });
				html += node(24, y, 176, 50, p.name.toUpperCase() + (p.up ? '' : ' (DOWN)'),
					'↓' + fmtRate(r.down) + ' ↑' + fmtRate(r.up), '#eef5ff', '#90caf9', p.name);
			});
			html += node(390, 92, 190, 60, 'NNP PPU / PPE',
				_('硬件快车道 · %s').format(fmtPct(hwPct)), '#dcfce7', '#4ade80', '*');
			html += node(390, 190, 190, 60, 'BMU · DDR · ZCAM',
				_('bmu_free %s').format(d.bmu_free == null ? '—' : String(d.bmu_free)), '#f3e8ff', '#c084fc', '*');
			html += node(390, 288, 190, 60, 'CPU · softirq',
				_('慢车道 %s · %s MHz').format(fmtPct(sirq), cpuFreq(data)), '#fef3c7', '#fbbf24', '*');
			html += node(742, 92, 194, 56, 'NNP 硬件流表',
				_('已绑定 %s').format(d.bound == null ? '—' : String(d.bound)), '#e8f5e9', '#4ade80', '*');
			html += node(742, 190, 194, 56, '队列 / 丢弃',
				_('累计丢包 %s').format(String(d.drops)), d.drops ? '#fdecea' : '#f8fafc',
				d.drops ? '#ef9a9a' : '#cbd5e1', '*');
			html += node(742, 288, 194, 56, 'CPU 转发 / 首包',
				_('软中断 %s').format(fmtPct(sirq)), '#fef3c7', '#fbbf24', '*');
			leftY.forEach(function(o) {
				html += link(200, o.y + 25, 390, 122, o.p.role === 'wifi' ? 'wifi' : '', o.p.name);
				html += link(200, o.y + 25, 390, 220, '', o.p.name);
				html += link(200, o.y + 25, 390, 318, 'cpu', o.p.name);
			});
			html += link(580, 122, 742, 120, '', '*');
			html += link(580, 220, 742, 218, '', '*');
			html += link(580, 318, 742, 316, 'cpu', '*');
		} else {
			/* Client traffic view */
			html += node(24, 58, 184, 60, _('外网 / 上游') + ' ' + wanLabel,
				'↓' + fmtRate(downMbps) + '  ↑' + fmtRate(upMbps), '#eef5ff', '#90caf9', '*');
			html += node(24, 176, 184, 58, _('内网 / 同 BSS 直通'),
				_('芯片内直通 · 不经外网'), '#f8fafc', '#cbd5e1', '*');
			html += node(382, 40, 205, 56, 'NNP / PPE 硬件快车道',
				_('%s · %s').format(fmtPct(hwPct), fmtRate(fastMbps)), '#dcfce7', '#4ade80', '*');
			html += node(382, 140, 205, 56, 'Wi-Fi WED + NPU',
				_('无线硬件卸载 · %s').format((data.bands || []).length ? _('已启用') : _('未检测到无线')),
				'#f3e8ff', '#c084fc', '*');
			html += node(382, 240, 205, 56, 'CPU 慢车道',
				_('软中断 %s · %s').format(fmtPct(sirq), fmtRate(cpuMbps)), '#fef3c7', '#fbbf24', '*');

			html += link(208, 88, 382, 68, '', '*');
			html += link(208, 88, 382, 168, 'wifi', '*');
			html += link(208, 88, 382, 268, 'cpu', '*');
			html += link(208, 205, 382, 168, 'wifi', '*');
			html += link(208, 205, 382, 268, 'cpu', '*');

			var n = Math.max(clients.length, 1);
			var gap = Math.min(54, 250 / n);
			var startY = Math.max(20, 190 - ((n - 1) * gap) / 2);
			clients.forEach(function(c, i) {
				var y = startY + i * gap;
				var key = String(c.mac || '').toUpperCase();
				var label = c.name || c.mac;
				var sub = c.ifname + (c.signal !== '-' ? ' · ' + c.signal : '');
				var rate = n ? (d.wan_down_bps / 1e6) / n : 0;
				html += node(706, y, 230, 46, label.length > 20 ? label.slice(0, 19) + '…' : label,
					sub + ' · ~' + fmtRate(rate), '#eef5ff', '#90caf9', key);
				html += link(587, 68, 706, y + 23, '', key);
				html += link(587, 168, 706, y + 23, 'wifi', key);
				html += link(587, 268, 706, y + 23, 'cpu', key);
			});
			if (!clients.length)
				html += '<text x="820" y="200" text-anchor="middle" font-size="12" fill="#64748b">' +
					esc(_('暂无 DHCP / Wi-Fi 客户端')) + '</text>';
		}
		html += '</svg>';
		this.el.sankey.innerHTML = html;
		var self2 = this;
		this.el.sankey.querySelectorAll('.zsoc-node').forEach(function(g) {
			g.addEventListener('click', function() {
				var k = g.getAttribute('data-key');
				self2.selectedClient = (self2.selectedClient === k) ? null : k;
				self2.paintSankey();
			});
		});
	},

	paintTrend: function() {
		var pts = this.trend || [];
		var mode = this.trendMode;
		var W = 920, H = 150, pad = 26;
		var vals = pts.map(function(p) { return Math.max(0, num(p[mode])); });
		var max = Math.max.apply(null, vals.concat([1]));
		var path = '', area = '';
		if (pts.length > 1) {
			pts.forEach(function(_, i) {
				var x = pad + (W - pad * 2) * i / (MAX_POINTS - 1);
				var y = H - 16 - (H - 36) * vals[i] / max;
				path += (i ? ' L' : 'M') + x.toFixed(1) + ' ' + y.toFixed(1);
			});
			var lastX = pad + (W - pad * 2) * (pts.length - 1) / (MAX_POINTS - 1);
			area = path + ' L' + lastX.toFixed(1) + ' ' + (H - 16) +
				' L' + pad + ' ' + (H - 16) + ' Z';
		}
		var unit = mode === 'rate' ? 'Mbps' : (mode === 'kpps' ? 'Kpps' : '%');
		this.el.trend.innerHTML = '<svg viewBox="0 0 ' + W + ' ' + H +
			'" width="100%" style="height:150px">' +
			'<line x1="' + pad + '" y1="' + (H - 16) + '" x2="' + (W - pad) + '" y2="' + (H - 16) +
			'" stroke="#cbd5e1"/>' +
			'<line x1="' + pad + '" y1="16" x2="' + pad + '" y2="' + (H - 16) + '" stroke="#cbd5e1"/>' +
			'<text x="4" y="20" font-size="10" fill="#64748b">' + esc(max.toFixed(1) + ' ' + unit) + '</text>' +
			'<text x="4" y="' + (H - 6) + '" font-size="10" fill="#64748b">0</text>' +
			(area ? '<path d="' + area + '" fill="rgba(22,163,74,.16)"/>' : '') +
			(path ? '<path d="' + path + '" fill="none" stroke="#16a34a" stroke-width="2"/>' : '') +
			'</svg>';
	},

	paintPorts: function() {
		var d = this.lastDerived || {}, data = this.lastData || {};
		var ports = data.ports || [];
		this.el.portGrid.innerHTML = ports.map(function(p) {
			var r = d.port_rates[p.name] || { down: 0, up: 0, drops: 0 };
			var bad = r.drops > 0;
			return '<div class="zsoc-mini"><b>' + esc(p.name.toUpperCase()) +
				' <span style="font-weight:400;color:var(--zm)">(' + esc(p.role) + ' · ' +
				esc(p.speed || '-') + ' · ' + (p.up ? 'UP' : 'DOWN') + ')</span></b>' +
				'↓' + esc(fmtRate(r.down)) + ' · ↑' + esc(fmtRate(r.up)) + '<br>' +
				'<span class="' + (bad ? 'bad' : '') + '">' +
				(bad ? _('丢弃 %s').format(String(r.drops)) : _('无丢包')) + '</span></div>';
		}).join('') || '<div class="zsoc-mini">' + _('未读取到端口统计') + '</div>';

		var wifiMap = {};
		(data.wifi || []).forEach(function(w) {
			var b = wifiMap[w.ifname] || { n: 0, sig: [] };
			b.n++;
			if (w.signal) b.sig.push(w.signal);
			wifiMap[w.ifname] = b;
		});
		var bands = data.bands || [];
		this.el.bandGrid.innerHTML = bands.length ? bands.map(function(b) {
			var wm = wifiMap[b.iface] || { n: 0, sig: [] };
			return '<div class="zsoc-mini"><b>' + esc(b.band) + ' · ' + esc(b.iface) + '</b>' +
				_('信道 %s · TX %s · %s 个终端').format(esc(b.channel), esc(b.txpower), wm.n) +
				(wm.sig.length ? '<br>' + esc(wm.sig.slice(0, 3).join(' / ')) : '') + '</div>';
		}).join('') : '<div class="zsoc-mini">' + _('未检测到活跃无线射频') + '</div>';
	},

	paintClients: function() {
		var d = this.lastDerived || {}, data = this.lastData || {};
		var list = clientsOf(data);
		var per = list.length ? (d.wan_down_bps / 1e6) / list.length : 0;
		var rows = list.map(function(c) {
			return '<tr><td>' + esc(c.name) + '</td><td>' + esc(c.mac) + '</td><td>' + esc(c.ip) + '</td>' +
				'<td>' + esc(c.ifname) + '</td><td>' + esc(c.signal) + '</td>' +
				'<td>~' + esc(fmtRate(per)) + '</td>' +
				'<td>' + (c.wifi ? _('Wi-Fi WED / NPU') : _('NNP PPE 硬件直通')) + '</td></tr>';
		});
		this.el.clientTbl.innerHTML = '<table class="zsoc-tbl"><thead><tr>' +
			'<th>' + _('设备名') + '</th><th>MAC</th><th>IP</th><th>' + _('接入位置') + '</th>' +
			'<th>' + _('信号') + '</th><th>' + _('下行速率 (均分估算)') + '</th><th>' + _('加速路径') + '</th>' +
			'</tr></thead><tbody>' +
			(rows.length ? rows.join('') : '<tr><td colspan="7">' + _('暂无 DHCP / Wi-Fi 客户端') + '</td></tr>') +
			'</tbody></table>';
	},

	paintRaw: function() {
		var nnp = (this.lastData && this.lastData.nnp) || {};
		var txt = [nnp.status, nnp.ft_stats, nnp.ext_hooks].filter(Boolean).join('\n---\n');
		this.el.raw.textContent = txt || _('未读取到 /sys/kernel/debug/nnp 状态节点');
	}
});

function cpuFreq(data) {
	return (data.cpu && data.cpu.freq_mhz) ? data.cpu.freq_mhz + ' MHz' : '-';
}
