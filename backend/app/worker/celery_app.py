from celery import Celery
from kombu import Exchange, Queue

from app.core.config import settings

EVENT_QUEUE = settings.CELERY_EVENT_QUEUE

celery_app = Celery(
    "relayops",
    broker=settings.REDIS_URL,
    include=["app.worker.tasks"],
)
celery_app.conf.update(
    broker_connection_retry_on_startup=True,
    broker_connection_max_retries=3,
    broker_connection_timeout=5,
    task_publish_retry=True,
    task_publish_retry_policy={
        "max_retries": 3,
        "interval_start": 0.2,
        "interval_step": 0.5,
        "interval_max": 2.0,
    },
    broker_transport_options={
        "visibility_timeout": settings.CELERY_VISIBILITY_TIMEOUT_SECONDS,
    },
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_ignore_result=True,
    task_store_errors_even_if_ignored=False,
    task_default_queue=EVENT_QUEUE,
    task_default_exchange=EVENT_QUEUE,
    task_default_exchange_type="direct",
    task_default_routing_key=EVENT_QUEUE,
    task_queues=(
        Queue(
            EVENT_QUEUE,
            Exchange(EVENT_QUEUE, type="direct", durable=True),
            routing_key=EVENT_QUEUE,
            durable=True,
        ),
    ),
    task_routes={
        "app.worker.tasks.process_event": {
            "queue": EVENT_QUEUE,
            "routing_key": EVENT_QUEUE,
        }
    },
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_acks_on_failure_or_timeout=True,
    worker_cancel_long_running_tasks_on_connection_loss=True,
    worker_prefetch_multiplier=1,
    task_default_delivery_mode="persistent",
    task_soft_time_limit=settings.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS,
    task_time_limit=settings.CELERY_TASK_HARD_TIME_LIMIT_SECONDS,
    task_track_started=False,
)
