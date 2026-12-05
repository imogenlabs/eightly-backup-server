# Troubleshooting

## The agent cannot connect

**"this port answers plain HTTP"** or **"check the server address and HTTPS listener"**. The agent always uses HTTPS. Check the address, and that you gave `-port 8007` when connecting straight to the server. The default port is 443, which is meant for a reverse proxy. If the server runs with `EBS_TLS=off`, point the agent at the proxy that provides HTTPS instead.

**"TLS fingerprint mismatch"** or a message about a saved pin. The agent remembers each server's certificate. The server's certificate has changed since, or `-fingerprint` differs from the saved pin. If you replaced the certificate on purpose, check the new fingerprint under **Security, Agents**, then delete the pin file the message names.

**"server rejected the API token (401)"**. The token file is wrong, was written for another server, or the token's user was removed or changed role. Create a new enrollment token and enroll again.

**"invalid, expired, or already-used enrollment token".** An enrollment token works once and expires after an hour. Create another under **Security, Agents**.

**Address is on a private network.** The agent allows servers on private addresses. The server's own outbound connections (to remotes, cloud targets and alert webhooks) refuse private addresses by default, to prevent a stolen login being used to probe your network.

## A backup is refused

**"this server is too old to keep file paths exactly; upgrade it before backing up".** The agent is newer than the server. Upgrade the server first, then the agents.

**A backup of two folders with the same name is refused.** `/a/data` and `/b/data` both restore under `data/`. If both hold a file at the same path, the run is refused before anything is sent. Back them up in separate runs or with different `-id` values.

**"point-in-time snapshot (-snapshot) is only supported on Windows".** Use `-pre` and `-post` hooks on Linux and macOS.

**A `-pre` hook failed.** Nothing is backed up when a pre hook fails. Run the hook by hand to see its error.

**Docker volume errors.** The agent runs `docker volume inspect` and reads the volume folder, so run it on the Docker host as a user who can do both.

## A restore fails

**"this backup uses path format ..., which this agent is too old to restore".** Upgrade the agent.

**The files are in a folder I did not expect.** Restores put each source under a folder named after it. See [The agent](agent.md#restore).

## The server

**The dashboard is a blank page or a directory listing.** When run by hand, the binary looks for the dashboard in `./web/static`, relative to where it is started. Use the Docker image or the `.deb`, or start it from the folder that holds `web/static`.

**Sessions are signed out after a restart.** The server could not read the file named by `EBS_AUTH_SECRET_PATH`, so it made a new secret. Keep `/etc/eightly-backup` on a persistent volume.

**A user I edited by hand has not changed.** The user list is read once at start. Restart the server after editing it, or use **Configuration, Access Control**.

**Read the log.** `journalctl -u eightly-backup` for the package, `docker logs eightly-backup` for Docker. Lines tagged `[SECURITY]` are denied or suspicious requests.

## Health check

`GET /api/health` answers without logging in:

```bash
curl -sk https://your-server:8007/api/health
```

To report a bug, open an issue and include the server and agent versions (`ebs-agent version`, and the version printed in the server's first log line). To report a security problem, follow [SECURITY.md](../SECURITY.md) and do not open an issue.
