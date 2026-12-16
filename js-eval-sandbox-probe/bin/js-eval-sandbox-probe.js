#!/usr/bin/env node
// js-eval-sandbox-probe: run a sandbox-escape payload corpus against a JS
// expression / JSONPath evaluator package and classify each payload.
const { runTarget, printReport } = require('../lib/runner');

const ADAPTERS = {
    'jsonpath-plus': '../lib/adapters/jsonpath-plus.js',
    'expr-eval': '../lib/adapters/expr-eval.js',
};

function usage() {
    return [
        'usage: js-eval-sandbox-probe --target <name> --module <pkg-dir> [options]',
        '  --target <name>     jsonpath-plus | expr-eval',
        '  --module <dir>      path to the installed package directory',
        '  --payload a,b       run only the listed payload ids',
        '  --canary <file>     canary file path (default: os.tmpdir()/js-eval-probe-<pid>.canary)',
        '  --fail-on-escape    exit 2 when any payload returns ESCAPE or ESCAPE-NOISY',
        '  --list              list payload ids for the target and exit',
    ].join('\n');
}

function parseArgs(argv) {
    const opts = {};
    for (let i = 2; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--target') opts.target = argv[++i];
        else if (arg === '--module') opts.module = argv[++i];
        else if (arg === '--payload') opts.only = argv[++i].split(',').filter(Boolean);
        else if (arg === '--canary') opts.canary = argv[++i];
        else if (arg === '--fail-on-escape') opts.failOnEscape = true;
        else if (arg === '--list') opts.list = true;
        else if (arg === '--help' || arg === '-h') { console.log(usage()); process.exit(0); }
        else { console.error(`unknown option: ${arg}\n${usage()}`); process.exit(2); }
    }
    if (!opts.target || !ADAPTERS[opts.target]) {
        console.error(`need --target <${Object.keys(ADAPTERS).join('|')}>\n${usage()}`);
        process.exit(2);
    }
    if (!opts.list && !opts.module) {
        console.error(`need --module <pkg-dir>\n${usage()}`);
        process.exit(2);
    }
    return opts;
}

const opts = parseArgs(process.argv);
const adapter = require(ADAPTERS[opts.target]);

if (opts.list) {
    for (const p of adapter.payloads) console.log(p.id);
    process.exit(0);
}

let report;
try {
    report = runTarget(adapter, opts.module, opts);
} catch (e) {
    console.error(`probe failed: ${e.message}`);
    process.exit(1);
}
const counts = printReport(report);
if (opts.failOnEscape && (counts.ESCAPE || counts['ESCAPE-NOISY'])) process.exit(2);
