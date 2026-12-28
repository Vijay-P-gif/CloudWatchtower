"""Application-lifetime work for export jobs and independent audit checks."""

import logging
import time

import audit_checkpoint
import export_jobs
import store


def run(stop):
    checkpoint_due = cleanup_due = 0
    while not stop.is_set():
        current = time.monotonic()
        try:
            if current >= checkpoint_due:
                checkpoint_due = current + audit_checkpoint.interval()
                audit_checkpoint.check(create=True)
            if current >= cleanup_due:
                cleanup_due = current + 60
                with store.engine.begin() as c:
                    export_jobs.cleanup(c, store.clock())
            if export_jobs.run_one(stop):
                continue
        except Exception as exc:
            logging.error("Background operation unavailable (%s)", type(exc).__name__)
        stop.wait(0.9)
