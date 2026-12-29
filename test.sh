#!/usr/bin/env bash
# Runs the unit tests that .github/tests.txt names. The arguments go to Maven, for which MVN can name another one than the wrapper.
set -e
cd "$(dirname "$0")"

TESTS=$(grep -v '^#' .github/tests.txt | tr -s '[:space:]' ',')
TESTS=${TESTS#,}
"${MVN:-./mvnw}" -pl unidbg-android,unidbg-art,unidbg-ios -am -Dmaven.test.skip=false -DfailIfNoTests=false "-Dtest=${TESTS%,}" "$@" test
