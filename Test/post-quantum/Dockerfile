# Isolated PHP 8.6 test runtime with X-Wing and PHPUnit's mbstring requirement.
# Official PHP image pinned by digest, checked 2026-12-18.
FROM php:8.6-cli-alpine@sha256:d233e7d29ceec08025f014a2c3ca72b05447efd979e4e52d2d51731fc629adb5
RUN apk add --no-cache oniguruma=6.9.10-r0 oniguruma-dev=6.9.10-r0 \
 && docker-php-ext-install -j2 mbstring \
 && apk del --no-cache oniguruma-dev \
 && php -r 'exit(function_exists("sodium_crypto_kem_enc") && extension_loaded("mbstring") ? 0 : 1);'
