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

The current worker only transitions accepted events to `ready_for_delivery`. It makes no HTTP requests and does not create delivery attempts or mark events delivered.

## Delivery lifecycle timing policy

Stage 5B.2 configures the future delivery execution envelope without changing the
current task behavior. Keep these validated settings in this order:

```text
DELIVERY_HTTP_DEADLINE_SECONDS
    < CELERY_TASK_SOFT_TIME_LIMIT_SECONDS
    < CELERY_TASK_HARD_TIME_LIMIT_SECONDS
CELERY_TASK_HARD_TIME_LIMIT_SECONDS + DELIVERY_RECOVERY_MARGIN_SECONDS
    < DELIVERY_LEASE_SECONDS
```

Defaults are 20, 60, 90, 30 and 180 seconds respectively. The HTTP deadline is
an absolute wall-clock deadline the future HTTP engine must enforce; per-operation
HTTP timeouts alone do not replace it. The recovery margin must be at least two
`DELIVERY_RECOVERY_POLL_INTERVAL_SECONDS` (5 seconds by default): one interval
for the next recovery poll and one interval of scheduler/database latency slack.
Pydantic settings validation
rejects invalid relationships at process startup. Do not override Celery's task
time limits from the worker command line without updating the validated settings
and reviewing the lease relationship.
