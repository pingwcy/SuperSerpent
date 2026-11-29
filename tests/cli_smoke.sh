#!/usr/bin/env bash
# SuperSerpent CLI 冒烟测试：文本/文件加解密往返、篡改检测、卷创建。
# 用法：bash tests/cli_smoke.sh [./build/bin/superserpent]
set -euo pipefail

BIN="${1:-./build/bin/superserpent}"
PW="test-password-12345"
MSG="hello superserpent, this is a round-trip test"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "==> selftest"
"$BIN" selftest

echo "==> text round-trip"
for mode in cbc gcm; do
    ENC="$("$BIN" encrypt-text --mode "$mode" --password "$PW" "$MSG")"
    DEC="$("$BIN" decrypt-text --mode "$mode" --password "$PW" "$ENC")"
    if [ "$DEC" != "$MSG" ]; then
        echo "ERROR: text round-trip failed ($mode)" >&2
        exit 1
    fi
    if "$BIN" decrypt-text --mode "$mode" --password "wrong-password" "$ENC" >/dev/null 2>&1; then
        echo "ERROR: wrong password accepted ($mode)" >&2
        exit 1
    fi
    echo "  $mode OK"
done

echo "==> hashes"
[ -n "$("$BIN" hash-text "abc")" ] || { echo "ERROR: hash-text empty" >&2; exit 1; }
"$BIN" hash-file "$BIN" >/dev/null

echo "==> file round-trip (1 MiB random data)"
head -c 1048576 /dev/urandom > "$TMP/plain.bin"

for mode in cbc gcm; do
    "$BIN" encrypt-file --mode "$mode" --password "$PW" -i "$TMP/plain.bin" -o "$TMP/enc.bin"
    "$BIN" decrypt-file --mode "$mode" --password "$PW" -i "$TMP/enc.bin" -o "$TMP/dec.bin"
    cmp "$TMP/plain.bin" "$TMP/dec.bin" || { echo "ERROR: file round-trip failed ($mode)" >&2; exit 1; }
    if "$BIN" decrypt-file --mode "$mode" --password "wrong-password" -i "$TMP/enc.bin" -o "$TMP/bad.bin" 2>/dev/null; then
        echo "ERROR: wrong password accepted ($mode)" >&2
        exit 1
    fi
    echo "  $mode OK"
done

echo "==> tamper detection"
cp "$TMP/enc.bin" "$TMP/tampered.bin"
printf '\xff' | dd of="$TMP/tampered.bin" bs=1 seek=100 conv=notrunc 2>/dev/null
if "$BIN" decrypt-file --mode gcm --password "$PW" -i "$TMP/tampered.bin" -o "$TMP/tampered.out" 2>/dev/null; then
    echo "ERROR: tampered file accepted" >&2
    exit 1
fi

echo "==> volume creation (5 MiB, FAT formatted)"
"$BIN" create-volume "$TMP/vol.bin" 5 --password "$PW"
"$BIN" create-volume "$TMP/vol2.bin" 5 --password "$PW" --no-format
if "$BIN" create-volume "$TMP/vol.bin" 5 --password "$PW" 2>/dev/null; then
    echo "ERROR: overwriting an existing volume was allowed" >&2
    exit 1
fi

echo "ALL CLI SMOKE TESTS PASSED"
