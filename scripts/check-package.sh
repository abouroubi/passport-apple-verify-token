#!/usr/bin/env bash
# Installs the packed package into a scratch project and loads it the ways consumers do:
# an ES module import, a CommonJS require() (Node's require(esm)), and CommonJS
# TypeScript projects compiled with the `module` settings the README says are supported.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
consumer="$(mktemp -d)"
trap 'rm -rf "$consumer"' EXIT

cd "$root"
npm run --silent build
tarball="$(npm pack --silent --pack-destination "$consumer")"

cd "$consumer"
echo '{ "name": "consumer", "private": true }' > package.json
dev_version() { node -p "require('$root/package.json').devDependencies['$1']"; }
npm install --silent --no-audit --no-fund "./$tarball" \
  "typescript@$(dev_version typescript)" "@types/node@$(dev_version @types/node)"

node --input-type=module -e "import { Strategy } from 'passport-apple-verify-token'; if (typeof Strategy !== 'function') process.exit(1);"
node --input-type=commonjs -e "if (typeof require('passport-apple-verify-token').Strategy !== 'function') process.exit(1);"

cat > main.ts <<'EOF'
import { Strategy } from 'passport-apple-verify-token';

const strategy = new Strategy({ clientId: 'com.example.app' }, (_parsedToken, appleId, done) => done(null, { appleId }));
if (strategy.name !== 'apple-verify-token') {
  throw new Error(`unexpected strategy name ${strategy.name}`);
}
EOF

for module in commonjs nodenext; do
  rm -rf out
  npx tsc main.ts --module "$module" --target es2022 --strict --types node --outDir out
  node out/main.js
  echo "CommonJS TypeScript consumer with module $module: ok"
done
