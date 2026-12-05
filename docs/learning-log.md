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
