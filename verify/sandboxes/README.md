# Local Verification Sandboxes

`tools/sandbox.py` is a pure-stdlib Docker lifecycle CLI for running isolated, loopback-only verification services against local proof-of-concepts.

## Safety Rails

- **Loopback-only publishing**: All published ports bind strictly to `127.0.0.1` (`127.0.0.1:<host>:<container>`).
- **Mandatory labels**: Every container receives `sec-research-sandbox=true` and `sec-research-template=<template>` (`compose` injects labels via a temporary override YAML).
- **Resource caps**: Defaults to `--memory 4g --cpus 2` on every container (and adds default `mem_limit` / `cpus` to Compose services that omit explicit limits).
- **Strict Compose validation**: `up compose` rejects `network_mode: host`, `0.0.0.0:` / `[::]:` bindings, implicit `host:container` bindings without `127.0.0.1`, and long-syntax `published:` entries without `host_ip: 127.0.0.1`.
- **Safe scoping**: `exec` and `down` refuse to interact with any container or Compose project that does not carry `sec-research-sandbox=true`.
- **Container name validation**: Names must match `^[a-zA-Z0-9][a-zA-Z0-9_.-]*$` (no `..`, max 128 chars).

If Docker is unavailable in the environment, run `bash tools/bootstrap_remote.sh --stack services` for native local fallbacks.

## Built-in Templates

| Template | Image | Default Binding | Default Env | Readiness Check |
|---|---|---|---|---|
| `clickhouse` | `clickhouse/clickhouse-server:24.8-alpine` | `127.0.0.1:18123:8123` | `CLICKHOUSE_USER=default`, `CLICKHOUSE_PASSWORD=example_local_pw`, `CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1` | `GET http://127.0.0.1:<port>/ping` == `Ok.` |
| `postgres` | `postgres:16-alpine` | `127.0.0.1:15432:5432` | `POSTGRES_PASSWORD=example_local_pw` | `pg_isready -U postgres` |
| `kafka` | `apache/kafka:3.8.0` (single-node KRaft) | `127.0.0.1:19092:9092` | `KAFKA_NODE_ID=1`, KRaft broker+controller, `KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://127.0.0.1:<port>` | TCP check + `kafka-broker-api-versions.sh` |
| `compose` | user-supplied `--compose-file` | must be explicit `127.0.0.1` / `[::1]` | project `-p sec-sb-<name>` | all services running & healthy |

## Quick Examples

```bash
# Start Postgres on default 127.0.0.1:15432
python3 tools/sandbox.py up postgres

# Start ClickHouse with custom port and extra native loopback port
python3 tools/sandbox.py up clickhouse --name ch-repro --port 18124 --extra-port 19000:9000

# Start single-node KRaft Kafka with custom memory/CPU budget
python3 tools/sandbox.py up kafka --name kafka-repro --memory 3g --cpus 2 --timeout 120

# Start a validated loopback-only Compose stack
python3 tools/sandbox.py up compose --name app-stack --compose-file verify/cases/<slug>/poc/docker-compose.yml

# Inspect all running/stopped sandboxes
python3 tools/sandbox.py status

# Execute a command inside a labeled sandbox
python3 tools/sandbox.py exec sec-sb-postgres -- psql -U postgres -c "SELECT version();"

# Tear down one sandbox or all labeled sandboxes
python3 tools/sandbox.py down ch-repro
python3 tools/sandbox.py down --all
```

Always run `python3 tools/sandbox.py down --all` (or tear down named sandboxes) when verification completes so no stray containers remain running.
