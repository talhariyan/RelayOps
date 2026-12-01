# Background event processing

Apply database migrations before starting Stage 4 processes:

```sh
cd backend
alembic upgrade head
```

Run the dispatcher and Celery worker as separate long-lived processes. Do not run either inside the FastAPI application process:

```sh
cd backend
python -m app.worker.outbox_dispatcher
```

```sh
cd backend
celery -A app.worker.celery_app:celery_app worker \
  --loglevel=INFO --queues=event-processing
```

Set `REDIS_URL` and the `OUTBOX_*`, `EVENT_PROCESSING_*`, and `CELERY_*` settings from the deployment environment. Run multiple dispatcher processes freely; PostgreSQL row locks and `SKIP LOCKED` coordinate claims.

Use Redis with persistence enabled, durable storage, monitoring, backups, and a no-eviction policy for broker data. AOF with `appendfsync everysec` is a practical baseline, but can lose recent writes during a host failure. The PostgreSQL outbox reconciler republishes events that remain pending after the configured grace period. Duplicate publication and task delivery are expected and handled through database state transitions.

The event task accepts only the event UUID. It first finishes Stage 4 event
preparation when needed, then attempts an atomic delivery claim. A duplicate task
for an active lease, a not-yet-due retry, or a terminal event is a safe no-op.
For a successful claim, the worker reads the event and current endpoint settings,
validates and resolves the destination for that attempt, decrypts the current
signing secret, and calls the approved HTTP delivery engine once. Database
transactions are closed before DNS resolution and HTTP. The worker records the
normalized result through the delivery lifecycle service.

The dispatcher/recovery process also calls the expired-delivery recovery service
on each poll. It marks expired in-progress attempts interrupted and schedules a
retry or terminal failure using PostgreSQL state. Published events still in
`ready_for_delivery` are rediscovered after `OUTBOX_RECONCILE_AFTER_SECONDS`;
the existing outbox row and dispatcher claim-token fencing are reused. The
reconciler does not reset a live dispatcher claim and does not make a future
`next_attempt_at` eligible early. Stale ready work for a manually inactive live
endpoint stays paused and is rediscovered after reactivation. Soft-deleted
endpoints remain eligible for accepted events. Multiple dispatchers may run
concurrently.

Delivery is at least once. If a destination accepts a request and the worker
crashes before the completion transaction commits, lease recovery may schedule
another HTTP request. Consumers should use `X-RelayOps-Event-Id` for their own
deduplication. Fencing prevents an old worker from overwriting newer database
state; it cannot undo or fence a remote side effect. Celery does not schedule
HTTP retries: PostgreSQL `next_attempt_at` and the outbox are authoritative.

## Delivery lifecycle timing policy

Keep the delivery execution envelope in this validated order:

```text
DELIVERY_HTTP_DEADLINE_SECONDS
    < CELERY_TASK_SOFT_TIME_LIMIT_SECONDS
    < CELERY_TASK_HARD_TIME_LIMIT_SECONDS
CELERY_TASK_HARD_TIME_LIMIT_SECONDS + DELIVERY_RECOVERY_MARGIN_SECONDS
    < DELIVERY_LEASE_SECONDS
```

Defaults are 20, 60, 90, 30 and 180 seconds respectively. The HTTP deadline is
an absolute monotonic deadline enforced by the HTTP delivery engine; per-operation
HTTP timeouts alone do not replace it. The recovery margin must be at least two
`DELIVERY_RECOVERY_POLL_INTERVAL_SECONDS` (5 seconds by default): one interval
for the next recovery poll and one interval of scheduler/database latency slack.
Pydantic settings validation
rejects invalid relationships at process startup. Do not override Celery's task
time limits from the worker command line without updating the validated settings
and reviewing the lease relationship.

## Delivery-time DNS executor lifecycle

The SSRF resolver uses a fixed-size `ThreadPoolExecutor` and matching bounded
semaphore. The module registers an `os.register_at_fork(after_in_child=...)`
hook that replaces both objects in each Celery prefork child. The child never
reuses the parent's executor locks or semaphore state; each long-lived worker
child owns its resolver pool.

The DNS timeout is one monotonic deadline covering both semaphore acquisition
and waiting for `getaddrinfo`. Cancelling a future does not interrupt a running
system DNS lookup. A permit remains occupied until that lookup actually returns,
which keeps stalled lookups bounded to the configured pool size. If every lookup
blocks permanently, later lookups time out waiting for capacity. Python's
`ThreadPoolExecutor` also joins its worker threads during interpreter shutdown,
so a permanently blocked system resolver call can prevent graceful child
shutdown. The process supervisor's hard-stop policy remains the final bound.
If deployments require forcibly terminating DNS work, move resolution into a
killable subprocess or use a resolver with cancellable I/O; both add lifecycle
and operational complexity and are not part of this implementation.
