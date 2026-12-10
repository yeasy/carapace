#!/usr/bin/env bash
# Verify the documented local-tarball install as a consumer, not a workspace.
set -euo pipefail
cd "$(dirname "$0")/.."
consumer="$(mktemp -d)"
trap 'rm -rf -- "$consumer"' EXIT
version="$(node -p "require('./packages/core/package.json').version")"
archive="$(npm pack --silent --workspace @carapace/core --pack-destination "$consumer")"
cd "$consumer"
printf '%s\n' '{"name":"carapace-install-smoke","private":true,"type":"module"}' >package.json
npm install --ignore-scripts --omit=optional --no-audit --no-fund "./$archive"
CARAPACE_EXPECTED_VERSION="$version" CARAPACE_ARCHIVE="$archive" node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { RuleEngine } from '@carapace/core';

const directory = 'node_modules/@carapace/core';
const pkg = JSON.parse(readFileSync(`${directory}/package.json`, 'utf8'));
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
assert.equal(pkg.name, '@carapace/core');
assert.equal(pkg.version, process.env.CARAPACE_EXPECTED_VERSION);
assert.equal(pkg.repository.url, 'git+https://github.com/yeasy/carapace.git');
assert.equal(pkg.repository.directory, 'packages/core');
assert.equal(lock.packages[directory].resolved, `file:${process.env.CARAPACE_ARCHIVE}`);
assert.ok(statSync(`${directory}/${pkg.types}`).isFile(), 'TypeScript declaration was shipped');
assert.equal(typeof new RuleEngine().evaluate, 'function');
console.log(`Verified local install of ${pkg.name}@${pkg.version} from yeasy/carapace`);
JS
