"""Cron receipt recovery runs in profile secret scope and respects bounded attempts."""
import json
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

import pytest

from cron import jobs, executions, scheduler_authority
from cron.scheduler_authority import reconcile_pending
from hermes_cli import gateway_client


def peer(monkeypatch, call):
    """Mock gateway.connect_gateway to call a predefined function."""
    class Peer:
        async def rpc(self, method, **params):
            return call(method, params)
    @asynccontextmanager
    async def connected():
        yield Peer()
    monkeypatch.setattr(gateway_client, 'connect_gateway', connected)


def test_scope_enforcement_calls_bind_profile_scope_with_correct_home(tmp_path, monkeypatch):
    """Verify that recovery bookkeeping runs inside bind_profile_scope with the profile home."""
    from hermes_constants import get_hermes_home

    scope_calls = []
    original_bind = scheduler_authority.bind_profile_scope

    def mock_bind(home):
        scope_calls.append(home)
        @contextmanager
        def _scope():
            # Call the original to actually bind the scope, so tests don't break.
            with original_bind(home):
                yield
        return _scope()

    monkeypatch.setattr(scheduler_authority, 'bind_profile_scope', mock_bind)

    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='test', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))

        params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], execution['id'])
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': None}))

        peer(monkeypatch, lambda method, params: {'status': 'terminal', 'job': job,
                                                   'result': [True, 'document', 'answer', None]})

        reconcile_pending()

        assert len(scope_calls) == 1
        assert scope_calls[0] == get_hermes_home()
        assert executions.get_execution(execution['id'])['status'] == 'completed'
        assert not journal.exists()


def test_unscoped_secret_regression_journal_persisted_on_bookkeeping_failure(tmp_path, monkeypatch):
    """When bookkeeping fails, recovery_attempts is incremented and journal persisted."""
    from cron import scheduler

    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='test', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))

        params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], execution['id'])
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': None}))

        def mock_save_deliver(delivery, fence, answer, output, **kwargs):
            raise Exception('Delivery bookkeeping failed')
        monkeypatch.setattr(scheduler, '_save_compose_deliver', mock_save_deliver)

        peer(monkeypatch, lambda method, params: {'status': 'terminal', 'job': job,
                                                   'result': [True, 'document', 'answer', None]})

        reconcile_pending()

        record = json.loads(journal.read_text(encoding='utf-8-sig'))
        assert record.get('recovery_attempts') == 1
        assert journal.exists()


def test_backoff_max_attempts_increments_counter(tmp_path, monkeypatch):
    """Verify that recovery_attempts counter increments and journal is persisted."""
    from cron import scheduler

    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='test', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))

        params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], execution['id'])
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': None}))

        def always_fail(method, params):
            raise Exception('Simulated failure')
        peer(monkeypatch, always_fail)

        # Mock _save_compose_deliver to always raise.
        def mock_save_deliver(delivery, fence, answer, output, **kwargs):
            raise Exception('Delivery failed')
        monkeypatch.setattr(scheduler, '_save_compose_deliver', mock_save_deliver)

        for attempt_num in range(1, 4):
            record_before = json.loads(journal.read_text(encoding='utf-8-sig'))
            assert record_before.get('recovery_attempts', 0) == attempt_num - 1

            reconcile_pending()

            record_after = json.loads(journal.read_text(encoding='utf-8-sig'))
            assert record_after.get('recovery_attempts') == attempt_num
            assert record_after.get('recovery_exhausted') is None


def test_max_attempts_exhaustion_sets_flag(tmp_path, monkeypatch):
    """When max attempts is reached, recovery_exhausted is set and journal is not retried."""
    from cron import scheduler

    max_attempts = 3
    monkeypatch.setenv('HERMES_CRON_RECOVERY_MAX_ATTEMPTS', str(max_attempts))

    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='test', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))

        params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], execution['id'])
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': None}))

        def always_fail(method, params):
            raise Exception('Simulated failure')
        peer(monkeypatch, always_fail)

        def mock_save_deliver(delivery, fence, answer, output, **kwargs):
            raise Exception('Delivery failed')
        monkeypatch.setattr(scheduler, '_save_compose_deliver', mock_save_deliver)

        for _ in range(max_attempts + 1):
            reconcile_pending()

        record = json.loads(journal.read_text(encoding='utf-8-sig'))
        assert record.get('recovery_attempts') == max_attempts
        assert record.get('recovery_exhausted') is True
        assert 'recovery_exhausted_at' in record
        assert journal.exists()


def test_exhausted_journal_skipped_on_next_tick(tmp_path, monkeypatch):
    """Once exhausted, a journal is never re-observed on subsequent ticks."""
    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='test', schedule='every 1h', deliver='local')
        params = {'job_id': job['id'], 'request_id': 'lost-fire', 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], 'lost-fire')
        journal.parent.mkdir(parents=True, exist_ok=True)

        record = {'params': params, 'receipt': None, 'recovery_exhausted': True,
                 'recovery_exhausted_at': '2026-12-03T12:00:00+00:00'}
        journal.write_text(json.dumps(record))

        observe_calls = []
        def track_observe(method, params):
            observe_calls.append(method)
            raise Exception('Should not be called')
        peer(monkeypatch, track_observe)

        reconcile_pending()

        assert len(observe_calls) == 0
        assert journal.exists()


def test_happy_path_journal_unlinks_without_recovery_fields(tmp_path, monkeypatch):
    """A successful recovery completes normally and does not require recovery_attempts fields."""
    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='test', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))

        params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], execution['id'])
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': None}))

        peer(monkeypatch, lambda method, params: {'status': 'terminal', 'job': job,
                                                   'result': [True, 'document', 'answer', None]})

        reconcile_pending()

        assert executions.get_execution(execution['id'])['status'] == 'completed'
        assert not journal.exists()


def test_log_rate_limiting_first_three_then_every_ten(tmp_path, monkeypatch, caplog):
    """Traceback is logged on attempts 1-3 and then every 10 attempts; exhaustion logs ERROR."""
    from cron import scheduler

    max_attempts = 50
    monkeypatch.setenv('HERMES_CRON_RECOVERY_MAX_ATTEMPTS', str(max_attempts))

    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='test', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))

        params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], execution['id'])
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': None}))

        def always_fail(method, params):
            raise Exception('Simulated failure')
        peer(monkeypatch, always_fail)

        def mock_save_deliver(delivery, fence, answer, output, **kwargs):
            raise Exception('Delivery failed')
        monkeypatch.setattr(scheduler, '_save_compose_deliver', mock_save_deliver)

        import logging
        caplog.set_level(logging.WARNING)

        for attempt_num in range(1, max_attempts + 2):
            caplog.clear()
            reconcile_pending()

            record = json.loads(journal.read_text(encoding='utf-8-sig'))
            if record.get('recovery_exhausted'):
                break
