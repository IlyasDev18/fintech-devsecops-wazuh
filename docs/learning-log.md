# Learning Log

Problems hit and how they were solved. This becomes the best part of the report.

| Date | Problem | Cause | Fix / lesson |
|------|---------|-------|--------------|
| 2026-12-03 | `docker` not found on Windows | Docker Engine is installed inside WSL Ubuntu, not Docker Desktop | Run all docker commands inside WSL |
| 2026-12-04 | `docker compose` unknown command | Ubuntu had only the deprecated `docker-compose` v1 (Python) | `sudo apt install docker-compose-v2` |
| 2026-12-04 | Worry: can containers write to a Windows folder? | `/mnt/c` is a 9p mount with no Linux permissions | Tested uid 101 and 10001 writes: OK. Postgres data must use a named volume |
| 2026-12-04 | Agent "Unable to connect to enrollment service" | Wazuh stack not started yet | Expected: the agent retries every 20s and connects once the manager is up (decoupling works) |
| 2026-12-04 | `wazuh-certs-tool.sh: find: command not found` during cert generation | Missing tool in the generator image | Certificates were still created; harmless warning |
| 2026-12-04 | First Wazuh start "took forever" | Not the git clone (14 MB) but pulling 3 images (~8 GB unpacked, ~2-3 GB download) | Images stay cached; `down -v` keeps them; avoid `docker system prune -a` |
| 2026-12-04 | Wazuh containers exited with code 127 | The cloned `wazuh-docker` folder was deleted while the containers ran; their bind-mounted config vanished | Removed leftovers, reinstalled in `~/finguard-siem/wazuh-docker` (WSL filesystem) |
| 2026-12-04 | Certificate generator "Setting UID" had no effect | `/mnt/c` ignores chown | Keep the official Wazuh files on the native WSL filesystem (D-003 updated) |
| 2026-12-04 | `monitoring/logtest.sh` printed nothing | `wazuh-logtest -q` suppresses the per-phase output the script greps for | Dropped `-q` |
| 2026-12-04 | Rule description showed `login success for ''` | Wazuh's JSON decoder maps the key `user` to the static field **dstuser** (and `srcip` to `srcip`) | Use `$(dstuser)` in rules; `same_srcip` works on our `srcip` field (confirmed open question B9.1) |
| 2026-12-04 | Would the agent container reach the manager via `host.docker.internal`? | `host-gateway` resolves to 172.17.0.1 on native Docker Engine | Works: agent enrolled as ID 001 and stays Active |
| 2026-12-04 | ✅ End-to-end test | attacker2 brute force (12 failures + success) | 100110 x11, 100111 (T1110.001) x1, 100113 (T1110) x1 in alerts.json |
| 2026-12-04 | Migration to `~/siem-devsecops`: copied files kept mode 777 from `/mnt/c` | drvfs reports every file as rwxrwxrwx | Normalised to 755/644, re-applied +x from the git index, `core.fileMode=true`; git status stayed clean |
| 2026-12-04 | On ext4, containers could no longer write their logs (folders owned by the host user) | Permissions are now real | `scripts/init_host.sh` gives `logs/app` to uid 10001 and `logs/nginx` to uid 101 (via a throwaway container, no sudo) |
| 2026-12-04 | Agent "Duplicate agent name" + manager "Invalid ID 001" after restart | The entrypoint saved the enrollment key only once; the agent later re-enrolled (ID 002) so the saved key was stale | Entrypoint now re-syncs the saved key every 15 s; removed agent 002 and the stale key; agent re-enrolled as ID 003 |
| 2026-12-04 | After a rebuild, EVERY request returned 500 (`get_logger() takes 1 positional argument`) | Only direct dependencies were pinned; a rebuild pulled opentelemetry-api 1.46.0 (released in between), incompatible with fastapi 0.165.1 | Pinned the whole dependency tree to the tested versions (1.45.3). **Lesson: pin transitive deps / use a lock file** - a strong argument for the Phase 2 lock + Trivy/SCA |
| 2026-12-04 | My write test appended a non-JSON line to the Nginx log | Careless check | Removed it (`sed` + `nginx -s reopen`); test log writes with the app's own requests instead |
| 2026-12-04 | Editing files from Windows through `\\wsl.localhost\...` reset the executable bit | Windows writes new files as 0644 | Edit inside WSL (VS Code Remote-WSL) or re-run `chmod +x` |
| 2026-12-04 | ✅ End-to-end test after migration | attacker1 brute force from `~/siem-devsecops` | 100110 x11, 100111 x1, 100113 x1; 21 tests pass in a Linux container; app and dashboard reachable from Windows |
| 2026-12-05 | Wazuh containers came back every time WSL started | The official compose sets `restart: always` | `restart: "no"` in `monitoring/docker-compose.override.yml`; start/stop with `up.sh`/`down.sh` (saves ~2.3 GB RAM when not needed) |
| 2026-12-05 | Flaky 401 in about 1 of 4 test runs ("token not yet valid (iat)") | The **WSL2 clock jumped backwards by 2.3 s** (measured), so a fresh token's `iat` was in the future | Integer `iat`/`exp` + 10 s `leeway` when decoding (standard clock-skew tolerance); the expired-token test now uses -60 s. **Lesson: never assume a monotonic wall clock in JWT checks** |
| 2026-12-05 | Logins took 1.3 s after adding `cpus: 1.0` to the app | Argon2id uses 4 parallel lanes; a 1-CPU CFS quota throttles them (0.14 s unlimited, 0.54 s at 2 CPUs) | App limit set to 4 CPUs. **Lesson: size CPU limits to the work's parallelism; measure, don't guess** |
| 2026-12-05 | Gitleaks flagged the phases document | `generic-api-key` matched a rule-map row (event filters) | Reviewed, pinned by fingerprint in `.gitleaksignore`. My first comment in that file quoted the text and was flagged too: never quote the false positive |
| 2026-12-05 | Trivy: 7 HIGH in the app image | Old cached base image + pip's vendored urllib3/msgpack/setuptools | `docker build --pull`, `apt-get upgrade`, `pip uninstall pip` → 0 HIGH/CRITICAL |
| 2026-12-05 | Semgrep: `$host` used in Nginx redirect/upstream | Client-controlled Host header (injection / poisoning) | Host allowlist `map`, unknown Host → 421 |
| 2026-12-05 | Trivy JSON reports owned by root on the host | Trivy container runs as root and wrote into the bind mount | The host shell writes the report from Trivy's stdout |
| 2026-12-05 | Gitleaks `dir` on the repo found keys in `deploy/secrets/` and IDs in logs | `dir` mode ignores `.gitignore` | Expected (they are git-ignored). The gate scans git history; the sample Trivy report had the base image's `GPG_KEY` env and was trimmed before committing |
| 2026-12-05 | Docker Bench run refused by the assistant's safety mode | It needs a privileged audit container (host PID, Docker socket, /etc) | Wrapped in `scripts/docker_bench.sh` for the machine owner to run deliberately |
| 2026-12-05 | ✅ Secret gate demo | Fresh clone, branch with a fake AWS secret | clean branch exit 0, secret branch exit 1 (`docs/reports/phase2/`) |
| 2026-12-05 | ✅ Double-spend race on PostgreSQL | 10 parallel transfers of 200 from 1,000 | 5 × 201, 5 × 422, balance 0.00 |
| 2026-12-25 | Plain `<script>` was not detected, the %-encoded one was | Wazuh's XML parser does not decode `&lt;` inside a `type="pcre2"` pattern | Write `\x3c`. **Lesson: test each signature in plain and encoded form** |
| 2026-12-25 | First container alerts never arrived | Logcollector looks for new files every 64 s, and the log did not exist when the agent started | Create the file up front (`init_host.sh`); `logcollector.vcheck_files=5` |
| 2026-12-25 | Truncated log not detected | Same 64 s interval: the file had grown back before the check | `vcheck_files=5`. Side effect: the agent re-reads the file, so old alerts repeat |
| 2026-12-25 | "Normal use" raised alerts on a second test run | The previous run used the same IP less than 5 min earlier, so counters were still warm | The baseline gets a fresh IP per run |
| 2026-12-25 | Slow brute force script crashed with "broken pipe" | Its 15 s pause equals Nginx's `keepalive_timeout` | New connection per try |
| 2026-12-25 | Rule tests took 105 s | One logtest session per case, and the manager loads the rules serially (~2 s each) | Share 4 sessions, with unique IPs and users per case: 7 s |
| 2026-12-25 | Trivy gate failed with no finding | Vulnerability database download timed out on a slow line | Download once with `--download-db-only --timeout 45m`, then run the gates |
| 2026-12-25 | 7 of 8 parallel wrong passwords returned 500 and left no security event | Two requests inserted the same `login_throttle` row; SQLite tests run one at a time and never saw it | `SELECT ... FOR NO KEY UPDATE` on the user after the hash check. **Lesson: an unhandled error is also a logging gap; test concurrency on the real database** |
| 2026-12-25 | Attacker containers could open the Wazuh API, indexer and dashboard | Compose publishes on 0.0.0.0 by default, reachable from every container through the host | Bind to 127.0.0.1. **Lesson: test isolation from the attacker's side** |
| 2026-12-25 | SQL injection hidden behind 1,500 `/**/` was not detected | Nested quantifiers exhausted PCRE2, which then reports "no match" | Possessive quantifiers. **Lesson: a regex that can blow up is an evasion** |
| 2026-12-25 | Path traversal above the site root raised nothing | Nginx answers 400 with an empty `$request_uri` | Log `$request` as `raw`, rule 100216 |
| 2026-12-25 | Distributed brute force missed in 1 of 5 live runs | The rule needed all 12 tries, and one hit the rate limit | Lower threshold. **Lesson: passing once is not a margin** |
