// Headless smoke test of the proposed page's JS: stub DOM + Chart, real JSON data.
// usage: node smoke.js <proposed.js> <results.json> <roc.json> <trials.json>
const fs = require('fs');
const [js, resF, rocF, trF] = process.argv.slice(2);
const els = {};
function el(id) {
  if (!els[id]) els[id] = {id, innerHTML: '', textContent: '', value: '', hidden: false, dataset: {}, children: [], disabled: false,
    classList: {contains: () => false, add() {}, remove() {}}, style: {},
    appendChild(c) { this.children.push(c); }, addEventListener() {}, querySelectorAll: () => [], querySelector: () => null,
    closest: () => null, insertAdjacentHTML() {}, set onclick(f) {}, set onchange(f) { this._onchange = f; }, set oninput(f) {}};
  return els[id];
}
global.document = {
  querySelector: s => el(s.replace(/^#/, '')), querySelectorAll: () => [], getElementById: id => el(id),
  createElement: t => ({tag: t, children: [], appendChild(c) { this.children.push(c); }}), readyState: 'complete', addEventListener() {}};
global.Chart = function (cv, cfg) { (global.CHARTS = global.CHARTS || []).push(cfg); return {destroy() {}, update() {}}; };
global.Chart.getChart = () => null;
const data = {'/api/results': resF, '/api/roc': rocF, '/api/trials': trF};
global.fetch = url => Promise.resolve({json: () => (url === '/api/live' ? {} : JSON.parse(fs.readFileSync(data[url])))});
global.setInterval = () => 0; global.clearInterval = () => {}; global.setTimeout = f => 0;
process.on('unhandledRejection', e => { console.error('RUNTIME ERROR:', e); process.exit(1); });
eval(fs.readFileSync(js, 'utf8'));
setImmediate(() => setImmediate(() => {
  const strip = h => String(h).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  for (const id of ['cmph', 'findings', 'tiles', 'cmptab tbody', 'r2cmpnote', 'matched', 'roch', 'earlier', 'heat', 'meta', 'quick']) {
    const e = els[id]; if (!e) { console.log(`[${id}] (not rendered)`); continue; }
    console.log(`\n[${id}]${e.hidden ? ' (hidden)' : ''}\n` + strip(e.innerHTML || e.textContent).slice(0, 1600));
  }
  const rs = els['runsel']; console.log('\n[runsel]', rs && strip(rs.innerHTML), '| value =', rs && rs.value);
  const pick = els['pick']; console.log('[pick] optgroups:', pick.children.length, '| options:', pick.children.reduce((n, g) => n + g.children.length, 0));
  console.log('charts:', (global.CHARTS || []).length);
}));
