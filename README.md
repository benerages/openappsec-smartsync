> **Unofficial fork.** This is a fork of [openappsec/smartsync](https://github.com/openappsec/smartsync), maintained for use with [openappsec-ui](https://github.com/benerages/openappsec-ui) and local management. It is not affiliated with or supported by Check Point. Please report problems with this fork here, not upstream.

## This fork

`docker build -f build/package/Dockerfile -t openappsec-smartsync .` builds the image. `ghcr.io/benerages/openappsec-smartsync` has the finished one, for x64; it replaces `ghcr.io/openappsec/smartsync` without other changes.

Changes to upstream:

- A file that has expired between listing and reading, usually the data carried over from the last window, no longer discards the new data of the window. Upstream stops there, so small sites learn more slowly.
- "Benign" for a parameter name has an effect. The local tuning service wrote this type as `parametername`, and upstream only knows `parameterName`.
- The detection of scanners starts. Upstream waits for a state file that nothing creates, so a scanner counts as an ordinary source. A source that sends the same suspicious pattern to three or more parameters now no longer counts for the learning, unless the source or the parameter is marked "Benign".
- Data with too few sources waits for up to 24 hours, counted for each source from the last window it was seen in. Upstream only looks at it in the very next window of two hours, so a site without any traffic in one window, for example at night, starts again from zero. While it waits, the level of what is already learned for this parameter does not go down, also not through a few visitors who send nothing suspicious. This needs [our storage image](https://github.com/benerages/openappsec-smartsync-shared-files) from 1.1.38-2 on, which keeps this data long enough.
- The level of an indicator does not fall below 0. Upstream lets each window with a scanner lower it further, so ordinary users then need many more windows to make up for that.
- A damaged state of the scanners detector is replaced, and while its new data cannot be read, the scanners already known still do not count.
- If the storage cannot be reached or reports an error of its own, reading is tried three times. Without the waiting data a window is not processed, so that data is not lost.
- The centralized data of the agents, which is off by default, is also learned without the scanners detector, with a file without data (`{}`) among it, and together with the data that waits.
- Paths that only scanners ask for, such as `/.env`, `/.git/config` or `/.ssh/`, are never learned from ordinary sources, and what was already learned for them is removed with the next data of the site. Trusted sources from the policy are not affected. Scanners often use a new address for each visit, so they count as many users and make these paths look normal. The list blocks nothing by itself. It only has [paths that no service needs](internal/app/learning/handlers/never_learned.go), and only from the root of a site: `/user/project/src/.env` is learned as before. If a site does serve such a file, use an exception, or `LEARN_ALL_PATHS=true` to turn the list off.
- Type learning carries data over from the last window of a day to the first of the next. Upstream assumes windows of one hour; the agent uses two hours.
- The log level is `info`. Upstream uses `debug`, which writes everything that is learned into the log. `LOG_LEVEL=debug` turns it on again.
- Built with current versions of Go and Alpine, and with an updated compression library. Upstream uses Go 1.18 and Alpine 3.13, which no longer get fixes.
- `.github/`: unit tests, a test with the other services, and the image.

---

<div align=center>
<img src="https://i2-s3-ui-static-content-prod-10.s3.eu-west-1.amazonaws.com/elpis/tree-no-bg-256.png" width="100" height="100"> 
<h1>openappsec/smartsync</h1>
</div>

## About

open-appsec is a machine learning security engine that preemptively and automatically prevent threats against Web Application & APIs.

open-appsec smartsync service is in charge of correlating learning data from multiple agent instances and delivering a unified learning model for each asset.

## open-appsec smartsync service compilation instructions

### Prequisites

In order to build the service process - golang 1.25 or newer must be deployed on build machine.
Instructions how to install golang can be found here: https://go.dev/doc/install

(The above is not needed when building the service as a container)

### Compiling smartsync service process

1. Clone this repository 
2. Build using golang

```bash
 $ git clone https://github.com/benerages/openappsec-smartsync.git
 $ cd openappsec-smartsync/
 $ go build -o server ./cmd/server/main.go
```

### Building smartsync service container

1. Clone this repository 
2. Build docker image using docker client

```bash
 $ git clone https://github.com/benerages/openappsec-smartsync.git
 $ cd openappsec-smartsync/
 $ docker build -f build/package/Dockerfile . -t smartsync
```

## License
open-appsec/smartsync is open source and available under the Apache 2.0 license.
