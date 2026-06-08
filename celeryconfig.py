# celeryconfig.py
beat_schedule = {
    'poll-cape-every-60s': {
        'task': 'ingestion.cape_poller.poll_cape_reports',
        'schedule': 60.0,
    },
}
