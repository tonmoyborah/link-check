#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
temp_dir=$(mktemp -d)
trap 'rm -rf "$temp_dir"' EXIT HUP INT TERM
json_jar=tests/lib/json-20240303.jar
set -- app/src/main/java/in/linkcheck/app/Checker.java \
    app/src/main/java/in/linkcheck/app/Fallback.java \
    app/src/main/java/in/linkcheck/app/HomeReview.java \
    app/src/main/java/in/linkcheck/app/Reputation.java \
    app/src/main/java/in/linkcheck/app/DomainHistory.java \
    app/src/main/java/in/linkcheck/app/PageCheck.java \
    app/src/main/java/in/linkcheck/app/Investigator.java tests/*Test.java
if command -v javac >/dev/null 2>&1; then
    javac -source 8 -target 8 -encoding UTF-8 -cp "$json_jar" -d "$temp_dir" "$@"
else
    java -m jdk.compiler/com.sun.tools.javac.Main -source 8 -target 8 -encoding UTF-8 -cp "$json_jar" -d "$temp_dir" "$@"
fi
for test in tests/*Test.java; do
    name=$(basename "$test" .java)
    case "$name" in
        CheckerTest) java -cp "$temp_dir:$json_jar" "$name" ;;
        LiveChecksTest) java -cp "$temp_dir:$json_jar" in.linkcheck.app.LiveChecksTest app/src/main/assets/phishing-sha256.bin ;;
        *) java -cp "$temp_dir:$json_jar" "in.linkcheck.app.$name" ;;
    esac
done
python3 tests/manifest_test.py
