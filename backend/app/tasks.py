from datetime import timedelta

from celery import Celery
from sqlalchemy import select

from .config import REDIS_URL
from .db import SessionLocal, init_db
from .models import Project, Scan, Schedule, utcnow
from .scanner import run_scan

celery_app = Celery("recon", broker=REDIS_URL, backend=REDIS_URL)
celery_app.conf.beat_schedule = {"dispatch-due-scans": {"task": "recon.dispatch_due_scans", "schedule": 60.0}}
celery_app.conf.timezone = "UTC"


@celery_app.task(name="recon.run_scan")
def run_scan_task(scan_id: str):
    init_db()
    run_scan(scan_id)


@celery_app.task(name="recon.dispatch_due_scans")
def dispatch_due_scans():
    init_db()
    now = utcnow()
    scan_ids = []
    with SessionLocal() as db:
        # Exactly one beat process is configured. Row locks make retries harmless on PostgreSQL.
        due = db.scalars(select(Schedule).where(Schedule.enabled.is_(True), Schedule.next_run_at <= now).with_for_update(skip_locked=True)).all()
        for schedule in due:
            project = db.get(Project, schedule.project_id)
            if not project or not project.active:
                continue
            running = db.scalar(select(Scan.id).where(Scan.project_id == project.id, Scan.state.in_(["queued", "running"])).limit(1))
            if running:
                schedule.next_run_at = now + timedelta(minutes=schedule.interval_minutes)
                continue
            from .api import project_data

            scan = Scan(project_id=project.id, profile=schedule.profile, project_snapshot=project_data(project))
            db.add(scan)
            db.flush()
            scan_ids.append(scan.id)
            schedule.next_run_at = now + timedelta(minutes=schedule.interval_minutes)
        db.commit()
    for scan_id in scan_ids:
        run_scan_task.delay(scan_id)
    return scan_ids
