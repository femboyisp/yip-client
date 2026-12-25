#!/usr/bin/env bash
# Android instrumented tests in CI, in two parts:
#   build:  builds the app and test APKs. This is the only part that downloads
#           (Gradle plugins, dependencies), so CI retries it.
#   run:    installs the two APKs on the running emulator and runs the tests
#           with adb. No Gradle, no downloads, and never retried.
set -euo pipefail

cd "$(dirname "$0")/../android"
APP=app/build/outputs/apk/debug/app-debug.apk
TEST=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
RUNNER=com.femboyisp.yip.test/androidx.test.runner.AndroidJUnitRunner

case "${1:-}" in
build)
  tries=3
  for i in $(seq 1 "$tries"); do
    if ./gradlew --no-daemon assembleDebug assembleDebugAndroidTest -PincludeX86_64; then
      exit 0
    fi
    if [ "$i" -lt "$tries" ]; then
      echo "build/download failed (try $i of $tries), retrying in 30 s" >&2
      sleep 30
    fi
  done
  echo "build/download failed $tries times" >&2
  exit 1
  ;;
run)
  adb install -r -t "$APP"
  adb install -r -t "$TEST"
  out=$(mktemp)
  adb shell am instrument -w -r "$RUNNER" | tee "$out"
  # am instrument exits 0 even when tests fail: read its result instead.
  if grep -q "^OK (" "$out" && ! grep -qE "FAILURES!!!|INSTRUMENTATION_FAILED|Process crashed" "$out"; then
    exit 0
  fi
  echo "instrumented tests failed" >&2
  exit 1
  ;;
*)
  echo "usage: $0 build|run" >&2
  exit 2
  ;;
esac
