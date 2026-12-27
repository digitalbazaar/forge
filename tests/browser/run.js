/**
 * Runs the unit tests in browsers.
 *
 * Bundles the tests with esbuild, serves them from a local server, and runs
 * them with mocha in browsers started by Playwright.
 *
 * usage: node tests/browser/run.js [options] [chromium] [firefox] [webkit]
 *
 * Copyright (c) 2026 Digital Bazaar, Inc.
 */
const esbuild = require('esbuild');
const fs = require('fs');
const http = require('http');
const path = require('path');
const playwright = require('playwright');
const {parseArgs} = require('util');

const BROWSERS = ['chromium', 'firefox', 'webkit'];
const ROOT = path.join(__dirname, '..', '..');

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <link rel="icon" href="data:," />
  <title>Forge Browser Tests</title>
</head>
<body>
  <div id="mocha"></div>
  <script src="/mocha.js"></script>
  <script src="/setup.js"></script>
  <script src="/tests.js"></script>
  <script src="/start.js"></script>
</body>
</html>
`;

// bundles a script for browsers, using the "browser" field in package.json
async function bundle(entry) {
  const result = await esbuild.build({
    absWorkingDir: ROOT,
    entryPoints: [entry],
    bundle: true,
    write: false,
    platform: 'browser',
    sourcemap: 'inline',
    // used by the `assert` package
    define: {'process.env.NODE_DEBUG': 'undefined', global: 'globalThis'},
    logLevel: 'warning'
  });
  return result.outputFiles[0].text;
}

async function buildFiles({grep, timeout}) {
  const [tests, worker, primeWorker] = await Promise.all([
    bundle('tests/browser/index.js'),
    bundle('tests/browser/worker.js'),
    bundle('lib/prime.worker.js')
  ]);
  const options = {ui: 'bdd', timeout, grep};
  return {
    '/': HTML,
    '/mocha.js': fs.readFileSync(
      path.join(path.dirname(require.resolve('mocha')), 'mocha.js'), 'utf8'),
    // no reporter, `start()` collects the results
    '/setup.js': `mocha.setup(${JSON.stringify(options)});
      mocha.reporter(function() {});`,
    '/tests.js': tests,
    '/start.js': '(' + start.toString() + ')();',
    '/worker.js': worker,
    // default location used by `forge.prime`
    '/forge/prime.worker.js': primeWorker
  };
}

// runs in the browser: starts mocha and collects the results
function start() {
  /* global window, mocha */
  const results = {passes: 0, pending: 0, failures: []};
  const runner = mocha.run(function() {
    window.testResults = results;
  });
  runner.on('pass', function() {
    results.passes++;
  });
  runner.on('pending', function() {
    results.pending++;
  });
  runner.on('fail', function(test, err) {
    results.failures.push({
      title: test.fullTitle(),
      message: String(err && err.message || err),
      stack: String(err && err.stack || '')
    });
  });
}

function serve(files) {
  const server = http.createServer((req, res) => {
    const file = Object.hasOwn(files, req.url) ? files[req.url] : null;
    if(file === null) {
      res.writeHead(404);
      return res.end();
    }
    const type = req.url === '/' ? 'text/html' : 'text/javascript';
    res.writeHead(200, {'Content-Type': type + '; charset=utf-8'});
    res.end(file);
  });
  return new Promise((resolve, reject) => {
    server.on('error', reject);
    // `localhost` is a secure context, which WebCrypto needs
    server.listen(0, 'localhost', () => resolve(server));
  });
}

// runs the tests in one browser, returns true if they passed
async function runBrowser(name, url, {headed, maxTime}) {
  const browser = await playwright[name].launch({headless: !headed});
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', err => errors.push(err));
    page.on('console', msg => {
      // skip debug messages of `forge.log`
      if(msg.type() !== 'debug') {
        console.log(`[${name}] ${msg.text()}`);
      }
    });
    const startTime = Date.now();
    await page.goto(url);
    // an error while loading the scripts means that tests are missing
    if(errors.length > 0) {
      throw errors[0];
    }
    await page.waitForFunction(
      () => window.testResults, null, {timeout: maxTime});
    const {passes, pending, failures} =
      await page.evaluate(() => window.testResults);
    failures.forEach(({title, message, stack}, i) => {
      console.log(`\n[${name}] ${i + 1}) ${title}\n  ${message}\n${stack}`);
    });
    const seconds = Math.round((Date.now() - startTime) / 1000);
    console.log(`[${name}] ${browser.version()}: ${passes} passing, ` +
      `${pending} pending, ${failures.length} failing (${seconds}s)`);
    return passes > 0 && failures.length === 0;
  } finally {
    await browser.close();
  }
}

async function main() {
  const {values, positionals} = parseArgs({
    allowPositionals: true,
    options: {
      // only run tests with a matching title
      grep: {type: 'string', short: 'g'},
      // show the browser windows
      headed: {type: 'boolean', default: false}
    }
  });
  const unknown = positionals.filter(name => !BROWSERS.includes(name));
  if(unknown.length > 0) {
    throw new Error(`Unknown browser "${unknown[0]}", ` +
      `expected one of: ${BROWSERS.join(', ')}.`);
  }
  const browsers = positionals.length > 0 ? positionals : BROWSERS;

  const files = await buildFiles({grep: values.grep, timeout: 30000});
  const server = await serve(files);
  const url = `http://localhost:${server.address().port}/`;
  let ok = true;
  try {
    for(const name of browsers) {
      try {
        ok = await runBrowser(
          name, url, {headed: values.headed, maxTime: 5 * 60 * 1000}) && ok;
      } catch(e) {
        console.error(`[${name}] ${e.stack || e}`);
        ok = false;
      }
    }
  } finally {
    server.close();
  }
  process.exitCode = ok ? 0 : 1;
}

main().catch(e => {
  console.error(e);
  process.exitCode = 1;
});
