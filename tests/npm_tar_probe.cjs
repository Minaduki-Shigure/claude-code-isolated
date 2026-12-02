'use strict';
// Exercise npm's bundled tar and offline package installation in disposable paths.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { createRequire } = require('node:module');
const { pathToFileURL } = require('node:url');

const npmRoot = path.resolve(process.argv[2] || '/usr/local/lib/node_modules/npm');
const tarRoot = path.join(npmRoot, 'node_modules/tar');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-tar-probe-'));
const expires = Date.now() + 15000;
const deadline = setTimeout(() => {
  console.error('npm tar probe exceeded 15 seconds');
  fs.rmSync(root, { recursive: true, force: true });
  process.exit(2);
}, 15000);

function archive (tar, entry, content = Buffer.alloc(0)) {
  const header = Buffer.alloc(512);
  new tar.Header({ mode: 0o644, size: content.length, ...entry }).encode(header, 0);
  const padding = Buffer.alloc((512 - content.length % 512) % 512);
  return Buffer.concat([header, content, padding, Buffer.alloc(1024)]);
}

async function extract (tar, cwd, input) {
  const unpack = tar.x({ sync: true, cwd });
  const warnings = [];
  unpack.on('warn', code => warnings.push(code));
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('sync extraction did not complete within 500ms')), 500);
    const done = error => {
      clearTimeout(timer);
      if (error) reject(error); else resolve();
    };
    unpack.once('end', () => done());
    unpack.once('finish', () => done());
    unpack.once('error', done);
    try { unpack.end(input); } catch (error) { done(error); }
  });
  return warnings;
}

async function main () {
  const checks = [];
  const implementations = {
    cjs: require(path.join(tarRoot, 'dist/commonjs/index.js')),
    esm: await import(pathToFileURL(path.join(tarRoot, 'dist/esm/index.js')).href)
  };
  for (const [name, tar] of Object.entries(implementations)) {
    const cwd = path.join(root, name);
    fs.mkdirSync(cwd);
    const warnings = await extract(tar, cwd,
      archive(tar, { path: 'missing-link', type: 'Link', linkpath: 'absent-target' }));
    assert.ok(warnings.includes('TAR_ENTRY_ERROR'), 'missing hardlink must report its entry error');
    assert.equal(fs.existsSync(path.join(cwd, 'missing-link')), false);
    checks.push(`npm-tar-${name}-error-stream-completes`);
    const body = Buffer.from('ordinary extraction still works\n');
    await extract(tar, cwd, archive(tar, { path: 'ordinary.txt', type: 'File' }, body));
    assert.deepEqual(fs.readFileSync(path.join(cwd, 'ordinary.txt')), body);
    checks.push(`npm-tar-${name}-normal-extraction`);
  }

  const packageDir = path.join(root, 'package');
  const consumerDir = path.join(root, 'consumer');
  const homeDir = path.join(root, 'home');
  for (const directory of [packageDir, consumerDir, homeDir]) fs.mkdirSync(directory);
  const userconfig = path.join(root, 'user.npmrc');
  const globalconfig = path.join(root, 'global.npmrc');
  fs.writeFileSync(userconfig, '');
  fs.writeFileSync(globalconfig, '');
  fs.writeFileSync(path.join(packageDir, 'package.json'), JSON.stringify({
    name: 'claude-isolation-npm-probe', version: '1.0.0', main: 'index.js',
    scripts: { install: 'node -e "require(\'fs\').writeFileSync(\'script-ran\',\'unexpected\')"' }
  }));
  fs.writeFileSync(path.join(packageDir, 'index.js'), 'module.exports = "offline-install-ok";\n');
  fs.writeFileSync(path.join(consumerDir, 'package.json'), '{"name":"npm-probe-consumer","version":"1.0.0","private":true}');
  const environment = {
    PATH: path.dirname(process.execPath) + ':/usr/bin:/bin',
    HOME: homeDir, TMPDIR: root, LANG: 'C.UTF-8',
    npm_config_cache: path.join(root, 'cache'),
    npm_config_userconfig: userconfig, npm_config_globalconfig: globalconfig,
    npm_config_registry: 'http://127.0.0.1:9',
    npm_config_update_notifier: 'false'
  };
  function npm (cwd, args) {
    const timeout = Math.min(5000, expires - Date.now());
    assert.ok(timeout > 0, 'probe time budget exhausted');
    const result = spawnSync(process.execPath, [path.join(npmRoot, 'bin/npm-cli.js'), ...args,
      '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--update-notifier=false'],
    { cwd, env: environment, encoding: 'utf8', timeout });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, result.stderr);
    return result.stdout;
  }
  const packed = JSON.parse(npm(packageDir, ['pack', '--json']));
  assert.equal(packed.length, 1);
  assert.equal(path.basename(packed[0].filename), packed[0].filename);
  const tarball = path.join(packageDir, packed[0].filename);
  assert.ok(fs.statSync(tarball).size > 0);
  npm(consumerDir, ['install', tarball, '--package-lock=false']);
  const consumerRequire = createRequire(path.join(consumerDir, 'package.json'));
  assert.equal(consumerRequire('claude-isolation-npm-probe'), 'offline-install-ok');
  assert.equal(fs.existsSync(path.join(consumerDir, 'node_modules/claude-isolation-npm-probe/script-ran')), false);
  checks.push('npm-offline-pack-install');

  const hash = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  const files = Object.fromEntries(['dist/commonjs/unpack.js', 'dist/esm/unpack.js']
    .map(file => [file, hash(path.join(tarRoot, file))]));
  return {
    checks, tar_version: JSON.parse(fs.readFileSync(path.join(tarRoot, 'package.json'), 'utf8')).version,
    files, package_json_sha256: hash(path.join(tarRoot, 'package.json'))
  };
}

main().then(result => console.log(JSON.stringify(result))).catch(error => {
  console.error(error.stack || error.message);
  process.exitCode = 1;
}).finally(() => {
  clearTimeout(deadline);
  fs.rmSync(root, { recursive: true, force: true });
});
