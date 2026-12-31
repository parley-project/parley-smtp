/*
 * The Parley SMTP server's page: the messages waiting in its queue, and the queue's history.
 * It looks as the DNS server's page does (page.css), in the colours of the host's theme.
 * A host imports it and calls mount(element, { call }), where call(method, path, body) reaches the server
 * and gives a promise of its answer. Every text from the server is put in the page with textContent.
 */

/** h('tag.class', {attributes}, children...) */
function h(spec, attrs, ...kids) {
	const [tag, ...classes] = spec.split('.');
	const el = document.createElement(tag || 'div');
	if (classes.length) el.className = classes.join(' ');
	for (const [k, v] of Object.entries(attrs || {})) {
		if (v === null || v === undefined || v === false) continue;
		if (k.startsWith('on')) el.addEventListener(k.substring(2), v);
		else el.setAttribute(k, v === true ? '' : v);
	}
	for (const k of kids.flat()) {
		if (k !== null && k !== undefined && k !== false) el.appendChild(k instanceof Node ? k : document.createTextNode(String(k)));
	}
	return el;
}

const EVERY = 5000;

function duration(ms) {
	const s = Math.max(0, Math.round(ms / 1000));
	if (s < 60) return s + ' s';
	if (s < 3600) return Math.round(s / 60) + ' min';
	if (s < 172800) return Math.round(s / 3600) + ' h';
	return Math.round(s / 86400) + ' days';
}

function bytes(n) {
	if (n < 1024) return n + ' B';
	if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
	return (n / 1048576).toFixed(1) + ' MB';
}

export function mount(element, options) {
	const call = options.call;
	const auto = h('input', { type: 'checkbox', checked: true });
	const flush = h('button.small', { type: 'button', onclick: () => change('/flush', 'Every message is being tried now') }, 'Retry all now');
	const refreshButton = h('button.small', { type: 'button', onclick: () => refresh() }, 'Refresh');
	const body = h('div');
	const toasts = h('div.toasts', { role: 'status' });
	const history = historyPanel();
	const queuePanel = h('section.panel', null,
			h('header', null, h('h2', null, 'Messages waiting for delivery'),
				h('label.auto', null, auto, h('span', null, 'Refresh every 5 s')), refreshButton, flush),
			h('div.body', null, body));
	const tabs = [['Queue', queuePanel], ['History', history.panel]].map(([name, panel]) => ({
		panel,
		button: h('button.small', { type: 'button', onclick: () => open(panel) }, name),
	}));
	const root = h('div.parley-smtp', null, h('div.tabs', null, tabs.map(t => t.button)), queuePanel, history.panel, toasts);
	element.replaceChildren(root);

	/** Show one tab's panel */
	function open(panel) {
		for (const t of tabs) {
			t.panel.hidden = t.panel !== panel;
			t.button.setAttribute('aria-pressed', String(t.panel === panel));
		}
		if (panel === history.panel) history.search();
		else refresh();
	}

	function historyPanel() {
		const day = d => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
		const from = h('input', { type: 'date', value: day(new Date()) });
		const to = h('input', { type: 'date', value: day(new Date()) });
		const type = h('select', null, h('option', { value: '' }, 'Every event'),
			h('option', { value: 'DELIVERED,FAILED,DEFERRED,EXPANDED' }, 'Delivery attempts'),
			['QUEUED', 'DELIVERED', 'DEFERRED', 'FAILED', 'EXPANDED', 'COMPLETED', 'DELETED']
				.map(t => h('option', { value: t }, t.charAt(0) + t.substring(1).toLowerCase())));
		const text = h('input', { type: 'search', placeholder: 'Address, id, status or text' });
		const list = h('div');
		const form = h('form.search', null, h('span', null, 'From'), from, h('span', null, 'to'), to, type, text,
			h('button.small', { type: 'submit' }, 'Search'));
		const panel = h('section.panel', null, h('header', null, h('h2', null, 'History')), h('div.body', null, form, list));
		panel.hidden = true;
		form.addEventListener('submit', e => { e.preventDefault(); search(); });

		const badge = t => h('span.badge' + ({ DELIVERED: '.ok', COMPLETED: '.ok', FAILED: '.bad', DELETED: '.bad' }[t] || ''), null, t.toLowerCase());
		const recipients = e => e.recipient || (e.recipients || []).join(', ');
		const result = e => h('td', null, (e.status ? e.status + ' ' : '') + (e.result || ''),
			e.remoteMta ? h('div.muted', null, 'via ' + e.remoteMta) : null);
		const when = e => h('td.tight', null, new Date(e.time).toLocaleString());
		const table = (heads, rows) => h('div.table-wrap', null, h('table', null,
			h('thead', null, h('tr', null, heads.map(t => h('th', null, t)))), h('tbody', null, rows)));
		/** the start of a date field's day, in the viewer's time zone */
		const start = (input, after) => {
			const [y, m, d] = input.value.split('-').map(Number);
			return y ? new Date(y, m - 1, d + after).getTime() : undefined;
		};

		async function search() {
			try {
				const q = await call('POST', '/history', { from: start(from, 0), until: start(to, 1), text: text.value,
					types: type.value ? type.value.split(',') : [] });
				if (!q.kept) {
					list.replaceChildren(h('div.empty', null, 'This server keeps no history.'));
					return;
				}
				if (!q.events.length) {
					list.replaceChildren(h('div.empty', null, 'Nothing found'));
					return;
				}
				list.replaceChildren(
					table(['Time', 'Event', 'Message', 'From', 'To', 'Result'], q.events.map(e => h('tr', null, when(e),
						h('td', null, badge(e.type)),
						h('td', null, h('button.small.mono', { type: 'button', onclick: () => timeline(e.id) }, e.id)),
						h('td', null, e.from || h('span.muted', null, '<>')),
						h('td', null, recipients(e)),
						result(e)))),
					q.events.length >= q.limit ? h('p.muted', null, 'The newest ' + q.limit + ' messages are shown; narrow the search to see others.') : '');
			} catch (e) {
				list.replaceChildren(h('div.err', null, e.message));
			}
		}

		async function timeline(id) {
			try {
				const q = await call('POST', '/history', { id });
				await dialog('Message ' + id, table(['Time', 'Event', 'Recipient', 'Result'], q.events.map(e => h('tr', null, when(e),
					h('td', null, badge(e.type)), h('td', null, recipients(e)), result(e)))));
			} catch (e) {
				say(e.message, true);
			}
		}

		return { panel, search };
	}

	/** What the table shows now, so that it is only drawn again when something changed */
	let shown = null;
	let busy = false;

	/** A notice at the bottom right, which goes by itself */
	function say(text, bad) {
		const t = h('div.toast.' + (bad ? 'bad' : 'ok'), null, text);
		toasts.appendChild(t);
		setTimeout(() => t.remove(), bad ? 9000 : 4500);
	}

	function draw(q) {
		const now = Date.now();
		const next = m => !m.pending || !m.nextAttempt ? (m.pending ? 'now' : '') : m.nextAttempt <= now ? 'now' : 'in ' + duration(m.nextAttempt - now);
		const key = JSON.stringify([q, q.messages.map(m => [duration(now - m.created), next(m)])]);
		if (key === shown) return;
		shown = key;
		flush.disabled = !q.total;
		if (!q.total) {
			body.replaceChildren(h('div.empty', null, 'The queue is empty'));
			return;
		}
		const button = (label, action, danger) => h('button.small' + (danger ? '.danger' : ''), { type: 'button', onclick: action }, label);
		const recipient = r => h('div.rcpt', null,
			h('span.badge' + (r.status === 'DELIVERED' ? '.ok' : r.status === 'FAILED' ? '.bad' : ''), null, r.status.toLowerCase()),
			h('span', null, r.address),
			r.attempts ? h('span.muted', null, r.attempts + (r.attempts === 1 ? ' try' : ' tries')) : null,
			r.lastResult ? h('div.result', null, (r.lastStatus ? r.lastStatus + ' ' : '') + r.lastResult) : null);
		body.replaceChildren(
			q.total > q.messages.length ? h('p.muted', null, 'The oldest ' + q.messages.length + ' of ' + q.total + ' messages are shown.') : '',
			h('div.table-wrap', null, h('table', null,
				h('thead', null, h('tr', null, ['Queued', 'From', 'Recipients', 'Size', 'Next try', ''].map(t => h('th', null, t)))),
				h('tbody', null, q.messages.map(m => h('tr', null,
					h('td', null, h('div', null, duration(now - m.created) + ' ago'), h('div.mono.muted', null, m.id)),
					h('td', null, m.from || h('span.muted', null, '<> (bounce)'), m.submitter ? h('div.muted', null, 'by ' + m.submitter) : null),
					h('td', null, m.recipients.map(recipient)),
					h('td.tight', null, bytes(m.size)),
					h('td.tight', null, next(m)),
					h('td.actions', null,
						button('View', () => view(m)),
						button('Retry', () => change('/queue/' + encodeURIComponent(m.id) + '/retry', 'Trying ' + m.id + ' now')),
						button('Delete', () => remove(m), true))))))));
	}

	async function refresh() {
		if (busy) return;
		busy = true;
		try {
			draw(await call('GET', '/queue'));
		} catch (e) {
			shown = null;
			body.replaceChildren(h('div.err', null, e.message));
		} finally {
			busy = false;
		}
	}

	async function change(path, done) {
		try {
			draw(await call('POST', path));
			say(done);
		} catch (e) {
			say(e.message, true);
			refresh();
		}
	}

	/** A modal dialog; answers true if its OK button closed it. Without okLabel it only has Close. */
	function dialog(title, content, okLabel) {
		return new Promise(resolve => {
			let ok = false;
			const close = () => box.close();
			const box = h('dialog.modal' + (okLabel ? '' : '.wide'), null,
				h('header', null, h('h2', null, title),
					h('button.x', { type: 'button', title: 'Close', 'aria-label': 'Close', onclick: close }, '\u00d7')),
				h('div.body', null, content),
				h('footer', null, h('button', { type: 'button', onclick: close }, okLabel ? 'Cancel' : 'Close'),
					okLabel ? h('button.danger', { type: 'button', onclick: () => { ok = true; close(); } }, okLabel) : null));
			box.addEventListener('mousedown', ev => { if (ev.target === box) close(); });
			box.addEventListener('close', () => {
				box.remove();
				resolve(ok);
			});
			root.appendChild(box);
			box.showModal();
		});
	}

	async function view(m) {
		try {
			const answer = await call('GET', '/queue/' + encodeURIComponent(m.id));
			await dialog('Message ' + m.id, h('pre.message', null, answer.text));
		} catch (e) {
			say(e.message, true);
		}
	}

	async function remove(m) {
		const sure = await dialog('Delete ' + m.id,
			h('p', null, 'The message is removed without being delivered, and the sender isn\'t told.'), 'Delete');
		if (sure) await change('/queue/' + encodeURIComponent(m.id) + '/delete', 'Deleted');
	}

	// a page that is no longer in the document stops asking
	const timer = setInterval(() => {
		if (!root.isConnected) clearInterval(timer);
		else if (auto.checked && !queuePanel.hidden && !root.querySelector('dialog')) refresh();
	}, EVERY);

	open(queuePanel);
}
