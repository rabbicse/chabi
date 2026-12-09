#!/usr/bin/env bash
# Builds the backend if needed and runs it from this directory, so it reads
# .env here (configure.sh writes it). Needs Java 21; the Maven wrapper fetches
# Maven itself.
set -euo pipefail
cd "$(dirname "$0")"
jar=target/chabi-fullstack-nextjs-java.jar
if [ ! -f "$jar" ] || [ -n "$(find pom.xml src -newer "$jar" -print -quit)" ]; then
  ./mvnw -q -B -DskipTests package
fi
exec java -jar "$jar"
