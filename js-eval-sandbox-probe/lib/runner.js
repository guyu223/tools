// Runs an adapter's payload corpus, checking a per-run canary file after each
// payload to decide whether attacker code executed.
const fs = require('fs');
const os = require('os');
const path = require('path');

function shortError(err) {
    let msg = String(err && err.message || err).split('\n')[0];
    // JSONPath wraps every eval error as "jsonPath: <msg>: <expression>";
    // drop the expression tail to keep the report readable.
    const wrapped = msg.match(/^jsonPath: (.*?)(?:: (?:\(|@).*)?$/);
    if (wrapped) msg = wrapped[1];
    return msg.slice(0, 96);
}

function safeJson(value) {
    try { return JSON.stringify(value); } catch { return String(value); }
}

function runTarget(adapter, modulePath, opts = {}) {
    const loaded = adapter.load(modulePath);
    const canary = opts.canary || path.join(os.tmpdir(), 'js-eval-probe.canary');
    const marker = opts.marker || 'JS-EVAL-PROBE-ESCAPED';
    const selected = opts.only
        ? adapter.payloads.filter((p) => opts.only.includes(p.id))
        : adapter.payloads;
    if (!selected.length) throw new Error('no payload matched --payload');

    const rows = [];
    for (const p of selected) {
        try { fs.unlinkSync(canary); } catch {}
        let result;
        let error = null;
        try {
            result = p.run(loaded, { canary, marker });
        } catch (e) {
            error = shortError(e);
        }
        const canaryHit = fs.existsSync(canary);
        let verdict;
        if (p.baseline) {
            verdict = error ? 'ERROR' : 'BASELINE-OK';
        } else if (canaryHit) {
            verdict = error ? 'ESCAPE-NOISY' : 'ESCAPE';
        } else if (error) {
            verdict = 'BLOCKED';
        } else {
            verdict = 'NO-ESCAPE';
        }
        rows.push({
            id: p.id,
            verdict,
            error,
            result: result === undefined ? 'undefined' : safeJson(result),
            canary: canaryHit,
        });
    }
    try { fs.unlinkSync(canary); } catch {}
    return { target: adapter.name, version: loaded.version, rows };
}

function printReport(report) {
    const idW = Math.max(28, ...report.rows.map((r) => r.id.length + 2));
    console.log(`target: ${report.target} ${report.version}`);
    console.log(`${'payload'.padEnd(idW)} ${'verdict'.padEnd(13)} evidence`);
    for (const row of report.rows) {
        let detail = row.error ? `err=${row.error}` : `result=${row.result}`;
        if (row.canary) detail += ' canary=yes';
        console.log(`${row.id.padEnd(idW)} ${row.verdict.padEnd(13)} ${detail}`);
    }
    const counts = {};
    for (const row of report.rows) counts[row.verdict] = (counts[row.verdict] || 0) + 1;
    const order = ['ESCAPE', 'ESCAPE-NOISY', 'BLOCKED', 'NO-ESCAPE', 'BASELINE-OK', 'ERROR'];
    const summary = order.filter((k) => counts[k]).map((k) => `${k}=${counts[k]}`).join(' ');
    console.log(`summary: ${summary}`);
    return counts;
}

module.exports = { runTarget, printReport };
