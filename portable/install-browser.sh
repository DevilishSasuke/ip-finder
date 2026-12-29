#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
export IP_FINDER_HOME="$ROOT_DIR"

exec "$SCRIPT_DIR/ip-finder.sh" install-browser "$@"
