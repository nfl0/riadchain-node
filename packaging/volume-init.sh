#!/bin/sh
set -eu

data_dir=/var/lib/riadchain

if [ "$(id -u)" = 0 ]; then
  mkdir -p "$data_dir"
  chown 1000:1000 "$data_dir"
  exec gosu riadchain /usr/local/bin/riadchaind "$@"
fi

exec /usr/local/bin/riadchaind "$@"
