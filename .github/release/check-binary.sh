#!/bin/bash
# check-binary.sh <binary> <version>: starts the server against a Redis of its own, adds a record over the API, looks it
# up over DNS and gets the error page of the web server. The one script here that is not shared with the other repositories. With REDIS_URL set it uses that
# (empty) database and starts none
set -euo pipefail

binary=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
version=$2

fail() {
    echo "::error::$*"
    [ ! -f "${log:-}" ] || tail -n 40 "$log" | cut -c1-600
    exit 1
}

"$binary" --version | tee version-output.txt
grep -qF "$version" version-output.txt || fail "--version does not say $version"

if [ -z "${REDIS_URL:-}" ]; then
    REDIS_URL=redis://127.0.0.1:6379/12
    case "$(uname -s)" in
        Linux)
            docker run -d -p 127.0.0.1:6379:6379 redis:8.2.10-alpine
            ;;
        Darwin)
            curl -fsSL https://download.redis.io/releases/redis-8.2.10.tar.gz -o redis.tar.gz
            echo "d33935732f7fc15476295fe05f5ce740927bc14847798e47b3f67b4f27b8b478  redis.tar.gz" | shasum -a 256 -c -
            tar -xzf redis.tar.gz
            make -C redis-8.2.10 -j4 MALLOC=libc redis-server >redis-build.log 2>&1 || {
                tail -n 30 redis-build.log
                fail "could not build Redis"
            }
            redis-8.2.10/src/redis-server --daemonize yes --bind 127.0.0.1 --save ''
            ;;
        *)
            # Redis has no Windows build of its own, Memurai is a compatible one
            choco install memurai-developer --yes --no-progress
            ;;
    esac
fi

# from an empty folder, as an installed command is started: next to the sources it would find files that it does not carry
export NODE_CONFIG_PATH="$PWD/config/default.toml"
log="$PWD/server.log"
cd "$(mktemp -d)"
"$binary" --dbs.redis="$REDIS_URL" --acme.email=test@example.com --api.port=5080 --dns.port=5053 --log.level=info >"$log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT

api=http://127.0.0.1:5080/v1/zone/example.com/records
for attempt in $(seq 1 60); do
    ! curl -fsS "$api" >/dev/null 2>&1 || break
    kill -0 "$pid" 2>/dev/null || fail "stopped while starting"
    [ "$attempt" -lt 60 ] || fail "the API never answered"
    sleep 1
done

curl -fsS -X POST -H 'Content-Type: application/json' -d '{"subdomain":"www","type":"A","address":"192.0.2.7"}' "$api" >/dev/null ||
    fail "the API does not take a record"
answer=$(node -e '
    const resolver = new (require("dns").promises.Resolver)();
    resolver.setServers(["127.0.0.1:5053"]);
    resolver.resolve4("www.example.com").then(list => console.log(list.join(" ")), err => console.log(err.message));
' | tr -d '\r')
[ "$answer" = 192.0.2.7 ] || fail "the DNS server answers '$answer', not 192.0.2.7"

page=$(curl -s --retry 10 --retry-connrefused --retry-delay 1 -H 'Host: nothing.example.com' http://127.0.0.1:6080/ || true)
grep -qi '404' <<<"$page" || fail "the web server does not give its error page: ${page:0:200}"

# a part of the server that crashes is started again and again, and the rest goes on working
crashes=$(grep -cE '"level":60|"msg":"Worker (died|exited)"' "$log" || true)
[ "$crashes" -eq 0 ] || fail "$crashes crashes in the log"
echo "serves the record it was given, and nothing crashed"
