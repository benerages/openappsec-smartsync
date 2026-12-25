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

def put(path, body):
    status, answer = call("PUT", STORAGE + path, body)
    assert status == 200, (path, status, answer)

def learn(asset, windows, decisions=(), scanners=(), every=ALL, name="url_param#q"):
    """The sources that send the indicator in each window, or None for a window without traffic. Returns its level."""
    if decisions:
        put(f"T/{asset}/tuning/decisions.data", {"decisions": decisions})
    path = f"T/{asset}/Indicators/Confidence"
    level = None
    for number, seen in enumerate(windows, 1):
        if seen is None:
            continue
        window = f"window_1_{number}"
        values = [{"key": "", "value": every or seen}, {"key": "x", "value": seen}]
        # a parameter that is always learned, to see when the window is done
        done, others = f"url_param#done{number}", ["10.1.0.1", "10.1.0.2", "10.1.0.3"]
        put(f"{path}/{window}/agent/data.data", {"window_logger": [
            {"key": name, "value": values},
            {"key": done, "value": [{"key": "", "value": others}, {"key": "x", "value": others}]}]})
        if scanners:
            keys = [{"key": key, "value": ["x"]} for key in "abc"]
            put(f"T/{asset}/ScannersDetector/{window}/agent/data.data", {"monitor": [{"key": scanner, "value": keys} for scanner in scanners]})
        status, answer = call("POST", "http://smartsync/api/sync", {"assetId": asset, "type": "Indicators/Confidence", "windowId": window})
        assert status == 200, (window, status, answer)
        def levels():
            status, body = call("GET", f"{STORAGE}{path}/remote/confidence.data")
            found = json.loads(body)["confidence_levels"] if status == 200 else []
            found = {key["key"]: sum(v["value"] for v in key["value"] if v["key"] == "x") for key in found or []}
            return found if found.get(done, 0) > 0 else None
        level = wait(f"{asset}, {window}", levels).get(name, 0)
    return level

ONE = ALL[:1]
benign = [{"decision": "benign", "eventType": "parametername", "eventTitle": "q"}]
for number, damaged in enumerate(["damaged", {"LastMonitors": [7]}]):
    put(f"T/damaged{number}/ScannersDetector/remote/state.data", damaged)
benign_sources = [{"decision": "benign", "eventType": "source", "eventTitle": source} for source in ALL]
results = {
    "three sources": (learn("three", [ALL] * 2) > 0, True),
    "one source of three": (learn("one", [ONE] * 2) > 0, False),
    "one source of three, benign parameter": (learn("benign", [ONE] * 2, benign) > 0, True),
    "three sources, one of them a scanner": (learn("scanner", [ALL] * 2, scanners=ONE) > 0, False),
    "three scanners, benign parameter": (learn("scanners-parameter", [ALL] * 2, benign, ALL) > 0, True),
    "three scanners, benign sources": (learn("scanners-sources", [ALL] * 2, benign_sources, ALL) > 0, True),
    "one scanner, a benign source": (learn("scanner-source", [ONE] * 2, benign_sources[:1], ONE, None) > 0, True),
    "one new source in each window, one window without traffic":
        (learn("quiet", [ALL[:1], ALL[1:2], None, ALL[2:]], every=None) > 0, True),
    "a scanner, damaged state of the scanners detector": (learn("damaged0", [ALL] * 2, scanners=ONE) > 0, False),
    "the same with other damage": (learn("damaged1", [ALL] * 2, scanners=ONE) > 0, False),
    "one new source on each of three days":
        (learn("days", [ALL[:1], *[None] * 12, ALL[1:2], *[None] * 12, ALL[2:]], every=None) > 0, False),
    "a scanner does not take the level below zero": (learn("negative", [ONE] * 3, scanners=ONE, every=[*ALL, "10.0.0.4"]), 0),
    "a path that is never learned": (learn("never", [ALL] * 2, name="url#/.git/config") > 0, False),
    "a similar path of a service": (learn("similar", [ALL] * 2, name="url#/user/project/.git/config") > 0, True),
}
wrong = [f"{name}: learned {got}" for name, (got, want) in results.items() if got != want]
print("\n".join(wrong) or "as expected")
sys.exit(bool(wrong))
EOF

# debug writes whole learning files into the log
if docker logs "$name-smartsync" 2>&1 | grep -q '"eventLogLevel":"debug"'; then echo "the log has debug messages by default"; exit 1; fi
docker logs "$name-smartsync" 2>&1 | grep -q '"eventLogLevel":"info"' || { echo "the log has no messages at all"; exit 1; }
