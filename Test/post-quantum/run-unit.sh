#!/usr/bin/env bash
# Run Vault's full PHPUnit suite with the X-Wing-capable PHP runtime.
set -euo pipefail

vault=$(cd "$(dirname "$0")/../.." && pwd)
kb_source=${KB_SOURCE:-$(cd "$vault/.." && pwd)/testing/kanboard-src}
phpunit_phar=${PHPUNIT_PHAR:-$(cd "$vault/.." && pwd)/testing/phpunit.phar}
[[ -f "$kb_source/vendor/autoload.php" && -f "$phpunit_phar" ]] || {
  echo 'Kanboard vendor files and a PHPUnit PHAR are required (KB_SOURCE, PHPUNIT_PHAR)' >&2
  exit 1
}

docker build -q -t vault-pq-test:local -f "$vault/Test/post-quantum/Dockerfile" "$vault" >/dev/null
docker run --rm --network none \
  -v "$kb_source:/kb:ro" \
  -v "$phpunit_phar:/phpunit.phar:ro" \
  -v "$vault:/plugins/Vault:ro" \
  -e PLUGINS_DIR=/plugins -w /kb vault-pq-test:local \
  php /phpunit.phar --no-configuration \
  --bootstrap /plugins/Vault/Test/post-quantum/bootstrap.php \
  /plugins/Vault/Test --no-coverage --colors=never --do-not-cache-result
