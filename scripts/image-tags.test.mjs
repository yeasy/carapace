import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const sha = '0123456789abcdef0123456789abcdef01234567';
const script = fileURLToPath(new URL('./image-tags.mjs', import.meta.url));
const run = (mode, ref, cwd, revision = sha) =>
  spawnSync(process.execPath, [script, mode, ref, revision], { cwd, encoding: 'utf8' });

function fixture(t, version = '0.12.0') {
  const cwd = mkdtempSync(join(tmpdir(), 'carapace-image-tags-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  for (const [name, packageVersion] of [['core', '0.12.0'], ['cli', version]]) {
    const path = join(cwd, 'packages', name);
    mkdirSync(path, { recursive: true });
    writeFileSync(join(path, 'package.json'), JSON.stringify({ name, version: packageVersion }));
  }
  return cwd;
}

test('main publishes only SHA and compatibility aliases', () => {
  const result = run('main', 'refs/heads/main');
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, `sha_tag=sha-${sha}\naliases=edge latest\n`);
});

test('official release publishes only SHA and matching numeric version', t => {
  const result = run('release', 'refs/tags/v0.12.0', fixture(t));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, `sha_tag=sha-${sha}\nrelease_tag=0.12.0\naliases=0.12.0\n`);
});

test('does not publish main aliases from develop or an abbreviated SHA', () => {
  assert.equal(run('main', 'refs/heads/develop').status, 1);
  assert.equal(run('main', 'refs/heads/main', undefined, '01234').status, 1);
});

test('rejects mismatched workspace versions', t => {
  const result = run('release', 'refs/tags/v0.12.0', fixture(t, '0.12.1'));
  assert.equal(result.status, 1);
  assert.match(result.stderr, /cli version 0.12.1 does not match v0.12.0/);
  assert.equal(result.stdout, '');
});

test('rejects branch, prerelease, malformed and mismatched release refs', t => {
  const cwd = fixture(t);
  for (const ref of ['refs/heads/main', 'refs/tags/v0.12.0-rc.1', 'refs/tags/0.12.0', 'refs/tags/v0.012.0', 'refs/tags/v0.12.1']) {
    const result = run('release', ref, cwd);
    assert.equal(result.status, 1, ref);
    assert.equal(result.stdout, '', ref);
  }
});

test('refuses to overwrite an existing release tag, but permits a matching rerun', () => {
  const old = `sha256:${'0'.repeat(64)}`;
  const proposed = `sha256:${'1'.repeat(64)}`;
  const check = (existing, incoming) => spawnSync(process.execPath,
    [script, 'check-release', '0.12.0', existing, incoming], { encoding: 'utf8' });
  assert.equal(check('', proposed).status, 0);
  assert.equal(check(old, old).status, 0);
  assert.equal(check(old, proposed).status, 1);
  assert.equal(check(old, '').status, 1);
  assert.match(check(old, proposed).stderr, /Refusing to replace existing release tag 0.12.0/);
});
