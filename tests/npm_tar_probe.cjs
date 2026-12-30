'use strict';
// Exercise the public package entry point and npm's real consumers offline.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawn } = require('node:child_process');
const { createRequire } = require('node:module');

const npmRoot = path.resolve(process.argv[2] || '/usr/local/lib/node_modules/npm');
const npmRequire = createRequire(path.join(npmRoot, 'package.json'));
const tar = npmRequire('tar');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-tar-probe-'));
// Docker tmpfs may prohibit exec. Real project binaries run in /workspace;
// the integration harness supplies its disposable workspace explicitly.
const projectRoot = fs.mkdtempSync(path.join(
  process.env.NPM_TAR_PROBE_WORKSPACE || os.tmpdir(), 'npm-tar-project-'));
const children = new Set();
const sockets = new Set();
const timers = new Set();
let server;
const expires = Date.now() + 45000;
const deadline = setTimeout(() => {
  console.error('npm tar probe exceeded 45 seconds');
  for (const child of children) child.kill('SIGKILL');
  for (const socket of sockets) socket.destroy();
  if (server) server.close();
  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(projectRoot, { recursive: true, force: true });
  process.exit(2);
}, 45000);
const hash = (data, algorithm = 'sha256', encoding = 'hex') =>
  crypto.createHash(algorithm).update(data).digest(encoding);
const sri = data => 'sha512-' + hash(data, 'sha512', 'base64');
const json = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const mkdir = (name, base = root) => {
  const directory = path.join(base, name);
  fs.mkdirSync(directory, { recursive: true });
  return directory;
};

function archive (entries) {
  const chunks = [];
  for (const entry of entries) {
    const content = Buffer.from(entry.content || '');
    const header = Buffer.alloc(512);
    new tar.Header({ mode: 0o644, size: content.length, ...entry }).encode(header, 0);
    chunks.push(header, content, Buffer.alloc((512 - content.length % 512) % 512));
  }
  return Buffer.concat([...chunks, Buffer.alloc(1024)]);
}

async function main () {
  const checks = [];
  const checkpoint = name => { checks.push(name); console.error("PASS npm fixture: " + name); };
  const resolved = npmRequire.resolve('tar');
  assert.ok(resolved.startsWith(npmRoot + path.sep));
  assert.equal(npmRequire('tar/package.json').version, '8.2.3');
  assert.equal(path.relative(npmRoot, resolved), 'node_modules/tar/dist/commonjs/index.min.js');
  // Match the actual CommonJS entry shipped in the integrity-checked release.
  assert.equal(hash(fs.readFileSync(resolved)),
    '5d9dabcc58750de6d133b2943d3c96a8ceeac630846994bc383dbbf26be96c26');
  checkpoint('npm-tar-public-default-entry');

  const normal = mkdir('normal');
  const body = 'ordinary extraction still works\n';
  const ordinary = archive([{ path: 'ordinary.txt', type: 'File', content: body }]);
  await tar.extract({ input: ordinary, cwd: normal });
  assert.equal(fs.readFileSync(path.join(normal, 'ordinary.txt'), 'utf8'), body);
  const syncDir = mkdir('sync');
  const warnings = [];
  tar.extractSync({ input: archive([{ path: 'missing-link', type: 'Link', linkpath: 'absent' }]),
    cwd: syncDir, onwarn: code => warnings.push(code) });
  assert.ok(warnings.includes('TAR_ENTRY_ERROR'));
  tar.extractSync({ input: ordinary, cwd: syncDir });
  assert.equal(fs.readFileSync(path.join(syncDir, 'ordinary.txt'), 'utf8'), body);
  checkpoint('npm-tar-default-extraction-and-error-completion');

  // Both link entries remain within this disposable fixture. The second link
  // must be rejected because the first changes how its parent traversal resolves.
  const safe = mkdir('safe');
  const linkWarnings = [];
  await tar.extract({ cwd: safe, onwarn: code => linkWarnings.push(code), input: archive([
    { path: 'inside', type: 'SymbolicLink', linkpath: '.' },
    { path: 'escape', type: 'SymbolicLink', linkpath: 'inside/../outside' },
  ]) });
  assert.ok(linkWarnings.length > 0, 'escaping symlink should report a warning');
  assert.equal(fs.existsSync(path.join(safe, 'escape')), false);
  assert.throws(() => fs.lstatSync(path.join(safe, 'escape')), { code: 'ENOENT' });
  checkpoint('npm-tar-symlink-chain-contained');

  const packageDir = mkdir('package', projectRoot);
  const consumer = mkdir('consumer', projectRoot);
  const home = mkdir('home');
  const cache = mkdir('cache');
  const userconfig = path.join(root, 'user.npmrc');
  const globalconfig = path.join(root, 'global.npmrc');
  fs.writeFileSync(userconfig, '');
  fs.writeFileSync(globalconfig, '');
  const environment = {
    PATH: path.dirname(process.execPath) + ':/usr/bin:/bin', HOME: home, TMPDIR: root,
    LANG: 'C.UTF-8', npm_config_cache: cache, npm_config_userconfig: userconfig,
    npm_config_globalconfig: globalconfig, npm_config_registry: 'http://127.0.0.1:9',
    npm_config_update_notifier: 'false', npm_config_fetch_retries: '0',
  };
  async function run (script, cwd, args, extra = {}, expected = 0) {
    const timeout = Math.min(8000, expires - Date.now());
    assert.ok(timeout > 0, 'probe time budget exhausted');
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [script, ...args], {
        cwd, env: { ...environment, ...extra }, stdio: ['ignore', 'pipe', 'pipe'],
      });
      children.add(child);
      let stdout = '', stderr = '';
      const timer = setTimeout(() => child.kill('SIGKILL'), timeout);
      child.stdout.on('data', data => { stdout += data; });
      child.stderr.on('data', data => { stderr += data; });
      child.on('error', reject);
      child.on('close', (status, signal) => {
        clearTimeout(timer);
        children.delete(child);
        try {
          assert.equal(signal, null, `command timed out: ${args.join(' ')}`);
          if (expected === 0) assert.equal(status, 0, stderr);
          else assert.notEqual(status, 0, 'invalid checksum must fail');
          resolve({ stdout, stderr });
        } catch (error) { reject(error); }
      });
    });
  }
  const npm = (cwd, args) => run(path.join(npmRoot, 'bin/npm-cli.js'), cwd,
    ['--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--update-notifier=false', ...args]);
  const manifest = {
    name: 'claude-isolation-npm-probe', version: '1.0.0', main: 'index.js',
    bin: { 'isolation-probe-bin': 'bin.js' },
    scripts: { install: 'node -e "require(\'fs\').writeFileSync(\'script-ran\',\'unexpected\')"' },
  };
  fs.writeFileSync(path.join(packageDir, 'package.json'), JSON.stringify(manifest));
  fs.writeFileSync(path.join(packageDir, 'index.js'), 'module.exports = "offline-install-ok";\n');
  // npm pack must make declared bins executable even if the source is not.
  fs.writeFileSync(path.join(packageDir, 'bin.js'), '#!/usr/bin/env node\nconsole.log("offline-bin-ok");\n', { mode: 0o644 });
  fs.writeFileSync(path.join(consumer, 'package.json'), '{"name":"npm-probe-consumer","version":"1.0.0","private":true}');
  const packed = JSON.parse((await npm(packageDir, ['pack', '--json'])).stdout);
  assert.equal(packed.length, 1);
  assert.ok(packed[0].files.some(file => file.path === 'index.js'));
  assert.ok(packed[0].files.some(file => file.path === 'bin.js' && (file.mode & 0o111)));
  assert.equal(path.basename(packed[0].filename), packed[0].filename);
  const tarball = path.join(packageDir, packed[0].filename);
  checkpoint('npm-offline-pack-contents-and-bin-mode');
  await npm(consumer, ['install', tarball]);
  const installed = path.join(consumer, 'node_modules', manifest.name);
  assert.equal(createRequire(path.join(consumer, 'package.json'))(manifest.name), 'offline-install-ok');
  assert.equal(fs.existsSync(path.join(installed, 'script-ran')), false);
  assert.ok(fs.statSync(path.join(installed, 'bin.js')).mode & 0o111,
    'installed bin must retain execute permission');
  assert.equal(json(path.join(consumer, 'package-lock.json')).packages['node_modules/' + manifest.name].version, '1.0.0');
  checkpoint('npm-offline-install-lockfile-and-no-lifecycle');
  await npm(consumer, ['ci']);
  assert.equal(fs.readFileSync(path.join(installed, 'index.js'), 'utf8'), 'module.exports = "offline-install-ok";\n');
  assert.equal(fs.existsSync(path.join(installed, 'script-ran')), false);
  assert.ok(fs.statSync(path.join(installed, 'bin.js')).mode & 0o111,
    'ci-installed bin must retain execute permission');
  const executable = await npm(consumer, ['exec', '--', 'isolation-probe-bin']);
  assert.ok(executable.stdout.includes('offline-bin-ok'));
  checkpoint('npm-offline-ci-and-exec-bin');

  fs.writeFileSync(path.join(packageDir, 'index.js'), 'module.exports = "updated-package";\n');
  const diff = await npm(consumer, ['diff', '--diff=' + installed, '--diff=' + packageDir]);
  assert.ok(diff.stdout.includes('-module.exports = "offline-install-ok";'), diff.stdout);
  assert.ok(diff.stdout.includes('+module.exports = "updated-package";'), diff.stdout);
  checkpoint('npm-offline-diff-installed-package');

  const rawPackage = archive([
    { path: 'package/package.json', type: 'File', content: JSON.stringify(manifest) },
    { path: 'package/index.js', type: 'File', content: 'module.exports = "fixture";\n' },
  ]);
  const lateTail = Buffer.alloc(32768, 0x61);
  const whole = Buffer.concat([rawPackage, lateTail]);
  const headerArchive = archive([
    { path: 'node-v24.23.0/include/node/node.h', type: 'File', content: '/* fixture header */\n' },
    { path: 'node-v24.23.0/include/node/common.gypi', type: 'File', content: '{}' },
  ]);
  const headerGzip = zlib.gzipSync(headerArchive);
  const requests = [];
  const stageId = '12345678-1234-4234-8234-123456789abc';
  const stagePath = '/-/stage/' + stageId + '/tarball';
  function later (callback) {
    const timer = setTimeout(() => { timers.delete(timer); callback(); }, 60);
    timers.add(timer);
  }
  server = http.createServer((request, response) => {
    requests.push(request.url);
    if (request.url === '/good.tgz' || request.url === '/bad.tgz') {
      response.writeHead(200, { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' });
      response.write(rawPackage);
      later(() => response.end(lateTail));
    } else if (request.url.endsWith('/node-v24.23.0-headers.tar.gz')) {
      response.writeHead(200, { 'content-type': 'application/octet-stream' });
      response.write(headerGzip);
      later(() => response.end());
    } else if (request.url.endsWith('/SHASUMS256.txt')) {
      const checksum = request.url.startsWith('/bad/') ? '0'.repeat(64) : hash(headerGzip);
      response.end(checksum + '  node-v24.23.0-headers.tar.gz\n');
    } else if (request.url === stagePath) {
      response.writeHead(200, { 'content-type': 'application/octet-stream', 'cache-control': 'public,max-age=3600' });
      response.end(fs.readFileSync(tarball));
    } else { response.writeHead(404); response.end(); }
  });
  server.on('connection', socket => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const origin = 'http://127.0.0.1:' + server.address().port;
  const options = { cache: path.join(cache, '_cacache'), registry: origin, noProxy: '127.0.0.1',
    ignoreScripts: true, fetchRetries: 0,
    fetchTimeout: 3000, replaceRegistryHost: 'never' };
  const pacote = npmRequire('pacote');
  await pacote.extract(origin + '/good.tgz', mkdir('integrity-good'), { ...options, integrity: sri(whole) });
  await assert.rejects(pacote.extract(origin + '/bad.tgz', mkdir('integrity-bad'),
    { ...options, integrity: sri(rawPackage) }), { code: 'EINTEGRITY' });
  checkpoint('npm-pacote-consumes-delayed-tail-and-checks-integrity');

  // Pre-fill only this private cache from the loopback fixture; the real npm
  // command below remains offline and must not make another HTTP request.
  const stageResponse = await npmRequire('npm-registry-fetch')(origin + stagePath, options);
  await stageResponse.arrayBuffer();
  const requestsBeforeStage = requests.length;
  const stageDir = mkdir('stage');
  await npm(stageDir, ['stage', 'download', stageId, '--registry=' + origin, '--json']);
  assert.equal(requests.length, requestsBeforeStage, 'offline stage should use private cache');
  const stageFile = path.join(stageDir, `${manifest.name}-${manifest.version}-${stageId}.tgz`);
  assert.deepEqual(fs.readFileSync(stageFile), fs.readFileSync(tarball));
  checkpoint('npm-offline-stage-download-manifest');

  const gypScript = npmRequire.resolve('node-gyp/bin/node-gyp.js');
  const localHeaders = path.join(root, 'headers.tar.gz');
  fs.writeFileSync(localHeaders, headerGzip);
  await run(gypScript, root, ['install', '--target=24.23.0', '--tarball=' + localHeaders,
    '--devdir=' + mkdir('headers-local')]);
  assert.equal(fs.readFileSync(path.join(root, 'headers-local/24.23.0/include/node/node.h'), 'utf8'), '/* fixture header */\n');
  checkpoint('npm-node-gyp-local-headers');
  await run(gypScript, root, ['install', '--target=24.23.0', '--dist-url=' + origin + '/good',
    '--devdir=' + mkdir('headers-stream')]);
  assert.equal(fs.readFileSync(path.join(root, 'headers-stream/24.23.0/include/node/node.h'), 'utf8'), '/* fixture header */\n');
  const rejected = await run(gypScript, root, ['install', '--target=24.23.0', '--dist-url=' + origin + '/bad',
    '--devdir=' + mkdir('headers-rejected')], {}, 1);
  assert.ok(rejected.stderr.includes('not match remote'), rejected.stderr);
  checkpoint('npm-node-gyp-delayed-stream-and-checksum-rejection');

  return { checks, npm_version: json(path.join(npmRoot, 'package.json')).version,
    tar_version: npmRequire('tar/package.json').version,
    default_entry: path.relative(npmRoot, resolved),
    default_entry_sha256: hash(fs.readFileSync(resolved)),
    package_json_sha256: hash(fs.readFileSync(npmRequire.resolve('tar/package.json'))) };
}

main().then(result => console.log(JSON.stringify(result))).catch(error => {
  console.error(error.stack || error.message);
  process.exitCode = 1;
}).finally(() => {
  clearTimeout(deadline);
  for (const timer of timers) clearTimeout(timer);
  for (const child of children) child.kill('SIGKILL');
  for (const socket of sockets) socket.destroy();
  if (server) server.close();
  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(projectRoot, { recursive: true, force: true });
});
