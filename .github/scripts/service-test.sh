#!/bin/sh
# Let SmartSync learn from the data of an agent, with the storage of open-appsec.
#   service-test.sh <image of this repository>
set -eu
image=$1
upstream=ghcr.io/openappsec
name=openappsec-service-$$
clean() {
  docker rm -f -v "$name-storage" "$name-smartsync" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
}
trap clean EXIT
trap 'exit 1' INT TERM

docker network create --internal "$name" >/dev/null
docker run -d --name "$name-storage" --network "$name" --network-alias storage --user root \
  --tmpfs /db "$upstream/smartsync-shared-files:1.1.38" >/dev/null
docker run -d --name "$name-smartsync" --network "$name" --network-alias smartsync -e SHARED_STORAGE_HOST=storage "$image" >/dev/null
docker run --rm -i --network "$name" python:3-alpine python - <<'EOF' || { docker logs "$name-smartsync" 2>&1 | tail -n 20; exit 1; }
import json, sys, time, urllib.error, urllib.request

def call(method, url, body=None, tenant="T"):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, {"X-Tenant-Id": tenant, "X-Trace-Id": "test"}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()

def wait(what, check, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            result = check()
            if result:
                return result
        except OSError:
            pass
        time.sleep(0.5)
    sys.exit(f"{what}: not within {seconds} seconds")

STORAGE = "http://storage/api/"
wait("storage", lambda: call("GET", STORAGE + "?list-type=2&prefix=T/")[0] == 200)
wait("smartsync", lambda: call("GET", "http://smartsync/health/live")[0] == 200)
ALL = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]

def learn(asset, seen, decisions=(), scanner=None):
    """Two windows: the first only creates the state. Returns the level of the indicator."""
    if decisions:
        call("PUT", f"{STORAGE}T/{asset}/tuning/decisions.data", {"decisions": decisions})
    path = f"{STORAGE}T/{asset}/Indicators/Confidence"
    level = None
    for number in 1, 2:
        window = f"window_1_{number}"
        values = [{"key": "", "value": ALL}, {"key": "x", "value": seen}]
        call("PUT", f"{path}/{window}/agent/data.data", {"window_logger": [{"key": "url_param#q", "value": values}]})
        if scanner:
            keys = [{"key": key, "value": ["x"]} for key in "abc"]
            call("PUT", f"{STORAGE}T/{asset}/ScannersDetector/{window}/agent/data.data", {"monitor": [{"key": scanner, "value": keys}]})
        call("POST", "http://smartsync/api/sync", {"assetId": asset, "type": "Indicators/Confidence", "windowId": window})
        time.sleep(1.5)
        status, body = call("GET", f"{path}/remote/confidence.data")
        levels = json.loads(body)["confidence_levels"] if status == 200 else []
        level = sum(value["value"] for key in levels for value in key["value"] if value["key"] == "x")
    return level

benign = [{"decision": "benign", "eventType": "parametername", "eventTitle": "q"}]
results = {
    "three sources": (learn("three", ALL) > 0, True),
    "one source of three": (learn("one", ALL[:1]) > 0, False),
    "one source of three, benign parameter": (learn("benign", ALL[:1], benign) > 0, True),
    "three sources, one of them a scanner": (learn("scanner", ALL, scanner=ALL[0]) > 0, False),
}
wrong = [f"{name}: learned {got}" for name, (got, want) in results.items() if got != want]
print("\n".join(wrong) or "as expected")
sys.exit(bool(wrong))
EOF
