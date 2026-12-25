#!/usr/bin/env bash
# Android instrumented tests in CI, in parts:
#   build:    builds the app and test APKs. This is the only part that
#             downloads (Gradle plugins, dependencies), so CI retries it.
#   run:      installs the two APKs on the running emulator and runs the
#             tests with adb. No Gradle, no downloads, and never retried.
#             Passes only if every @Test in app/src/androidTest ran and
#             passed: "OK (0 tests)" or a short count fails.
#   control:  runs a class that does not exist; passes only if the run is
#             judged failed, so a check that lets everything through shows.
#   check FILE: judges a saved `am instrument -r` output (for local tests
#             of the judging; no device needed).
set -euo pipefail

cd "$(dirname "$0")/../android"
APP=app/build/outputs/apk/debug/app-debug.apk
TEST=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
RUNNER=com.femboyisp.yip.test/androidx.test.runner.AndroidJUnitRunner
CONTROL_CLASS=com.femboyisp.yip.NoSuchInstrumentedTestForTheControlRun

# The number of tests the run must report.
expected_tests() {
  local n
  n=$(grep -rhoE '^[[:space:]]*@Test\b' app/src/androidTest | wc -l)
  [ "$n" -ge 1 ] || { echo "no @Test found in app/src/androidTest" >&2; return 1; }
  echo "$n"
}

# check OUTPUT_FILE EXPECTED: 0 when the run reports exactly EXPECTED passing tests.
check() {
  local out=$1 want=$2 ok
  if grep -qE 'FAILURES!!!|INSTRUMENTATION_FAILED|Process crashed|INSTRUMENTATION_STATUS_CODE: -2' "$out"; then
    echo "instrumented tests failed" >&2
    return 1
  fi
  # am instrument exits 0 even when tests fail: read its summary instead.
  ok=$(tr -d '\r' < "$out" | sed -n 's/^OK (\([0-9]*\) tests\{0,1\})$/\1/p' | tail -1)
  if [ -z "$ok" ]; then
    echo "no OK summary in the instrumentation output" >&2
    return 1
  fi
  if [ "$ok" != "$want" ]; then
    echo "instrumentation ran $ok tests, expected $want" >&2
    return 1
  fi
  echo "instrumented tests: $ok of $want passed"
}

instrument() { # [class]
  local args=(-w -r)
  [ -n "${1:-}" ] && args+=(-e class "$1")
  adb shell am instrument "${args[@]}" "$RUNNER"
}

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
  want=$(expected_tests)
  adb install -r -t "$APP"
  adb install -r -t "$TEST"
  out=$(mktemp)
  instrument | tee "$out"
  check "$out" "$want"
  ;;
control)
  want=$(expected_tests)
  out=$(mktemp)
  instrument "$CONTROL_CLASS" | tee "$out"
  # The run itself must have happened: no verdict from a missing device.
  grep -q 'INSTRUMENTATION_' "$out" || { echo "control: no instrumentation output" >&2; exit 1; }
  if check "$out" "$want"; then
    echo "control: a run of a class that does not exist passed the check" >&2
    exit 1
  fi
  echo "control: the run of a missing class was judged failed, as it must be"
  ;;
check)
  check "$2" "$(expected_tests)"
  ;;
*)
  echo "usage: $0 build|run|control|check FILE" >&2
  exit 2
  ;;
esac
