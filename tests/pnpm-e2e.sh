#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$repo"
go build -o "$scratch/saferun" ./cmd/saferun
"$scratch/saferun" setup
cp -R tests/fixtures/pnpm-project "$scratch/project"
cd "$scratch/project"

status=0
"$scratch/saferun" pnpm scan --format=sarif > "$scratch/report.json" || status=$?
test "$status" = 3
node - "$scratch/report.json" <<'JS'
const assert = require('node:assert/strict');
const report = JSON.parse(require('node:fs').readFileSync(process.argv[2]));
assert.equal(report.version, '2.1.0');
assert.ok(report.runs[0].results.some(result =>
    result.message.text.includes('.env.sandbox-marker') &&
    result.locations[0].physicalLocation.artifactLocation.uri === 'pnpm-lock.yaml'));
JS
diff -r "$repo/tests/fixtures/pnpm-project" .

# Repeat with a clean manifest, then require a stale lockfile to fail.
node -e "const fs = require('node:fs'); const p = require('./package.json'); delete p.scripts; fs.writeFileSync('package.json', JSON.stringify(p))"
cp -R . "$scratch/clean"
"$scratch/saferun" pnpm scan > "$scratch/clean.json"
node -e "require('node:assert/strict').equal(require(process.argv[1]).runs[0].results.length, 0)" "$scratch/clean.json"
diff -r "$scratch/clean" .
node -e "const fs = require('node:fs'); const p = require('./package.json'); p.dependencies['is-odd'] = '2.0.0'; fs.writeFileSync('package.json', JSON.stringify(p))"
cp -R . "$scratch/stale"
status=0
"$scratch/saferun" pnpm scan > "$scratch/stale.json" || status=$?
test "$status" = 1
test ! -s "$scratch/stale.json"
diff -r "$scratch/stale" .
