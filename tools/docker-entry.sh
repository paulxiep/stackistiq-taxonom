#!/bin/sh
# Install dependencies into the node_modules volume whenever package.json or the lockfile
# changes, then run the command.
set -e
state() { cat package.json package-lock.json 2>/dev/null | sha256sum | cut -d' ' -f1; }
if [ "$(cat node_modules/.deps-stamp 2>/dev/null)" != "$(state)" ]; then
  npm install --no-audit --no-fund --loglevel=error
  state > node_modules/.deps-stamp
fi
exec "$@"
