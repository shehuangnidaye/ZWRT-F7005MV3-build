'use strict';
'require baseclass';
'require rpc';
'require poll';
'require dom';

var callTopo = rpc.declare({
	object: 'luci.zte-topo',
	method: 'get_topology',
	params: [],
	expect: {}
});

function esc(s) {
	return String(s == null ? '' : s)
		.replace(/&/g, '&amp;').replace(/</g, '&lt;')
		.replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function fmtDur(sec) {
	sec = Number(sec) || 0;
	if (sec < 60) return sec + 's';
	if (sec < 3600) return Math.floor(sec / 60) + 'm ' + (sec % 60) + 's';
	return Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
}

function isDown(kind) {
	return /down|fail|loss/i.test(String(kind || ''));
}

return baseclass.extend({
	title: _('网络拓扑与链路告警'),

	load: function() {
		return callTopo();
	},

	render: function(data) {
		var self = this;
		data = data || {};
		self.data = data;

		var banner = E('div', { 'class': 'zte-topo-banner' });
		var summary = E('div', { 'class': 'zte-topo-summary' });
		var svgWrap = E('div', { 'class': 'zte-topo-svg' });
		var msgWrap = E('div', {});
		var evWrap = E('div', { 'class': 'zte-topo-events' });

		var style = E('style', {}, [
			'.zte-topo-banner{margin:14px 0;padding:12px 16px;border-radius:6px;font-weight:700;font-size:15px}',
			'.zte-topo-alert{background:#fdecea;color:#c62828;border:1px solid #ef9a9a}',
			'.zte-topo-ok{background:#e8f5e9;color:#1b5e20;border:1px solid #a5d6a7}',
			'.zte-topo-blink{animation:zteBlink 1.2s infinite}',
			'@keyframes zteBlink{0%,100%{opacity:1}50%{opacity:.55}}',
			'.zte-topo-summary{margin:10px 0;color:var(--text-color,#444)}',
			'.zte-topo-svg{overflow:auto;background:var(--body-bg,#fafafa);border:1px solid var(--border-color,#ddd);border-radius:6px;padding:8px}',
			'.zte-topo-events td.ev-down{color:#c62828;font-weight:700}',
			'.zte-topo-events td.ev-up{color:#1b5e20;font-weight:700}',
			'.zte-topo-tbl{width:100%;border-collapse:collapse;font-size:13px}',
			'.zte-topo-tbl th,.zte-topo-tbl td{padding:6px 8px;border-bottom:1px solid var(--border-color,#e5e5e5);text-align:left}'
		].join('\n'));

		var root = E('div', { 'id': 'zte-topo-root' }, [
			style,
			E('h3', {}, _('PON 链路状态')),
			banner,
			summary,
			E('h3', {}, _('实时网络拓扑')),
			svgWrap,
			msgWrap,
			E('h3', {}, _('掉线 / 重连记录')),
			evWrap
		]);

		self.banner = banner;
		self.summary = summary;
		self.svgWrap = svgWrap;
		self.msgWrap = msgWrap;
		self.evWrap = evWrap;
		self.update(data);

		poll.add(function() {
			return callTopo().then(function(res) {
				self.update(res || {});
			});
		}, 5);

		return root;
	},

	update: function(data) {
		var pon = data.pon || {};
		var leases = Array.isArray(data.leases) ? data.leases : [];
		var wifi = Array.isArray(data.wifi) ? data.wifi : [];
		var ports = Array.isArray(data.ports) ? data.ports : [];
		var events = Array.isArray(data.events) ? data.events : [];

		// Banner: red alert while PON/WAN link is down
		var down = (pon.up === false) || ((Number(pon.down_sec) || 0) > 0);
		var bcls = 'zte-topo-banner ' + (down ? 'zte-topo-alert zte-topo-blink' : 'zte-topo-ok');
		var btxt = down
			? _('⚠ 链路中断告警 · PON=%s · 已持续 %s · 事件=%s').format(
				pon.up === false ? _('断开') : _('在线/WAN异常'),
				fmtDur(pon.down_sec), pon.action || '-')
			: _('● PON 链路正常 · %s · OLT=%s').format(pon.mode || '-', pon.olt || '-');
		this.banner.className = bcls;
		this.banner.textContent = btxt;

		// Merge DHCP leases with WiFi association info
		var wifiMap = {};
		wifi.forEach(function(w) { wifiMap[String(w.mac).toUpperCase()] = w; });
		var nodes = leases.map(function(l) {
			var w = wifiMap[String(l.mac).toUpperCase()];
			return {
				mac: l.mac, ip: l.ip, name: l.name,
				via: w ? w.ifname : _('有线'),
				signal: w ? w.signal : '-'
			};
		});
		wifi.forEach(function(w) {
			if (!wifiMap[String(w.mac).toUpperCase()]) return;
			var seen = leases.some(function(l) {
				return String(l.mac).toUpperCase() === String(w.mac).toUpperCase();
			});
			if (!seen) nodes.push({ mac: w.mac, ip: '-', name: w.mac, via: w.ifname, signal: w.signal });
		});

		var activePorts = ports.filter(function(p) { return p.up && p.name !== 'lo'; });
		this.summary.textContent = _('在线设备 %s 台 · 活跃端口 %s 个 · 最近掉线/重连事件 %s 条').format(
			nodes.length, activePorts.length, events.length);

		// SVG topology (read-only, rendered fromleases + sysfs)
		var W = 920, cx = W / 2, topY = 56, devY = 250;
		var n = Math.max(nodes.length, 1);
		var gap = Math.min(150, (W - 80) / n);
		var startX = cx - ((n - 1) * gap) / 2;
		var lines = '';
		var boxes = '';
		nodes.forEach(function(dev, i) {
			var x = startX + i * gap;
			var label = dev.name || dev.mac;
			var sub = dev.ip + ' · ' + dev.via + (dev.signal !== '-' ? ' · ' + dev.signal : '');
			lines += '<path d="M' + cx + ' ' + (topY + 34) + ' C' + cx + ' ' + (topY + 120) +
				' ' + x + ' ' + (devY - 100) + ' ' + x + ' ' + (devY - 8) +
				'" fill="none" stroke="' + (down ? '#e53935' : '#5c9ce6') + '" stroke-width="2"/>';
			boxes += '<g>' +
				'<rect x="' + (x - 62) + '" y="' + devY + '" width="124" height="56" rx="8" ' +
				'fill="' + (down ? '#fdecea' : '#eef5ff') + '" stroke="' + (down ? '#ef9a9a' : '#90caf9') + '"/>' +
				'<text x="' + x + '" y="' + (devY + 22) + '" text-anchor="middle" font-size="12" font-weight="600" fill="#263238">' +
				esc(label.length > 16 ? label.slice(0, 15) + '…' : label) + '</text>' +
				'<text x="' + x + '" y="' + (devY + 41) + '" text-anchor="middle" font-size="10" fill="#546e7a">' +
				esc(sub.length > 20 ? sub.slice(0, 19) + '…' : sub) + '</text>' +
				'</g>';
		});
		var svg = '<svg viewBox="0 0 ' + W + ' 340" width="100%" style="min-width:720px;height:340px">' +
			'<rect x="' + (cx - 90) + '" y="' + topY + '" width="180" height="54" rx="10" ' +
			'fill="' + (down ? '#ffcdd2' : '#c8e6c9') + '" stroke="' + (down ? '#c62828' : '#2e7d32') + '" stroke-width="2"/>' +
			'<text x="' + cx + '" y="' + (topY + 24) + '" text-anchor="middle" font-size="14" font-weight="700" fill="#1b1b1b">ZX279133 · F7005MV3</text>' +
			'<text x="' + cx + '" y="' + (topY + 43) + '" text-anchor="middle" font-size="11" fill="#37474f">' +
			esc(down ? 'PON 链路中断' : ('PON ' + (pon.mode || '-') + ' · 在线')) + '</text>' +
			lines + boxes + '</svg>';
		this.svgWrap.innerHTML = n ? svg : '<div style="padding:24px;text-align:center">' + _('暂无 DHCP 客户端') + '</div>';

		// Device table
		var rows = nodes.map(function(d) {
			return E('tr', {}, [
				E('td', {}, [ d.name ]),
				E('td', {}, [ d.mac ]),
				E('td', {}, [ d.ip ]),
				E('td', {}, [ d.via ]),
				E('td', {}, [ d.signal ])
			]);
		});
		this.msgWrap.innerHTML = '';
		this.msgWrap.appendChild(E('table', { 'class': 'zte-topo-tbl' }, [
			E('thead', {}, [ E('tr', {}, [
				E('th', {}, _('设备名')), E('th', {}, _('MAC')), E('th', {}, _('IP')),
				E('th', {}, _('接入位置')), E('th', {}, _('信号'))
			]) ]),
			E('tbody', {}, rows)
		]));

		// Event table (red for down, green for recovery)
		var ev = events.slice().reverse().map(function(e) {
			var d = isDown(e.kind);
			return E('tr', {}, [
				E('td', {}, [ e.ts ]),
				E('td', { 'class': d ? 'ev-down' : 'ev-up' }, [
					d ? _('● 掉线') : _('● 恢复') + ' (' + e.kind + ')'
				]),
				E('td', {}, [ e.detail || '-' ]),
				E('td', {}, [ e.duration || '-' ]),
				E('td', {}, [ e.olt || '-' ])
			]);
		});
		this.evWrap.innerHTML = '';
		this.evWrap.appendChild(E('table', { 'class': 'zte-topo-tbl' }, [
			E('thead', {}, [ E('tr', {}, [
				E('th', {}, _('时间')), E('th', {}, _('事件')), E('th', {}, _('接口')),
				E('th', {}, _('持续时长')), E('th', {}, _('OLT ID'))
			]) ]),
			E('tbody', {}, ev.length ? ev : [ E('tr', {}, [ E('td', { colspan: 5 }, _('暂无掉线/重连记录')) ]) ])
		]));
	}
});
