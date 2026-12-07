# Raiden Status Page

Raiden serves its status page and administration API with Next.js and Neon Postgres. Vercel hosts the web application; **monitoring requires a separate, continuously running Node worker**. The web app does not run checks on incoming requests. Until the worker runs, new monitors remain unknown and stale results are marked unavailable.

## Web application

The Vercel project needs the Neon integration's `DATABASE_URL` in each environment where the app runs. The existing admin account was migrated from SQLite; its username and bcrypt password remain unchanged. Existing sessions were deliberately not migrated, so admins must sign in again. An admin whose initial password is marked for replacement must change it before using the dashboard. New passwords must be at least 12 characters and no more than 72 UTF-8 bytes.

For local development, install dependencies with `pnpm install` and start the web app with `pnpm dev`. It listens on port 3001. The app needs the same `DATABASE_URL` as the worker. Keep database credentials in the host's secret manager, not in source control.

## Monitoring worker

Run `pnpm worker` on an always-on Node.js 24 host with the same `DATABASE_URL`, a process supervisor, outbound network access, and the system `ping` executable if ICMP monitors are needed. The worker is **not** automatically started by Vercel. Monitor the worker itself and configure external alerting for its failure. Database leases prevent workers from recording duplicate results, but a stopped worker cannot collect checks.

HTTP checks do not follow redirects and accept 200–399 unless an expected status is set. DNS is resolved and pinned for each request, and private/non-unicast addresses are blocked unless explicitly allowed for the monitor. Ping falls back to TCP only when ICMP is unavailable and a fallback port is set. Docker may require `CAP_NET_RAW` or an appropriate `ping_group_range`. TCP and ping can reach private networks by design: restrict admin access to trusted operators and use a firewall as an additional egress boundary.

Three consecutive failed checks mark a service down; prior failures are degraded. Incidents start at the down threshold. Paused monitors do not contribute to overall status. Uptime percentages are successful checks divided by checks in the rolling window, not time-weighted availability. Daily bars use UTC. A blank bar means no data. The worker retains 90 days of check history and removes expired sessions and old login-throttle records.

The dashboard's **Check now** action queues a check; it does not run one in the web function. A running worker is required to process the queue. If a check is already in progress, the request is rejected instead of starting a duplicate.

## Migration from SQLite

`migrate-sqlite.cjs` copies a consistent snapshot of the old SQLite database to empty Neon tables. It preserves the source database, copies password hashes without printing them, verifies counts, and does not copy sessions. It refuses to run if any destination table contains data. This project has already been migrated; do not rerun it against the populated database. If the old SQLite app has accepted changes since the snapshot, reconcile those changes before any cutover rather than assuming they are present in Neon.

`pnpm dev:legacy` and `pnpm seed` are retained only for the old SQLite application; they do not manage Neon data and must not be used as the Vercel or worker startup command. The legacy server starts its own scheduler and may contact configured targets.

## Verification

`pnpm test:raiden` runs isolated API, authentication, scheduling, lease, and local-only HTTP monitor tests. No configured production targets are contacted by those tests. Run a security review and verify the worker's network reachability and ICMP permissions on its actual host before production cutover. Deploying the web app alone does not make monitoring operational.
