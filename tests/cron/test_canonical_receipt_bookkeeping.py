"""Canonical cron recovery settles attempts and never re-pauses an explicitly resumed job."""
from contextlib import asynccontextmanager
import json
import logging

import pytest

from agent import runtime_scope
from cron import jobs, executions, scheduler_authority
from hermes_cli import gateway_client
from hermes_constants import get_hermes_home


def peer(monkeypatch, call):
    class Peer:
        async def rpc(self, method, **params):
            return call(method, params)
    @asynccontextmanager
    async def connected():
        yield Peer()
    monkeypatch.setattr(gateway_client, 'connect_gateway', connected)


def test_recovered_receipt_finishes_foreign_execution_and_is_idempotent(tmp_path, monkeypatch):
    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='report', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))
        params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], execution['id'])
        journal.parent.mkdir(parents=True, exist_ok=True)
        saved = json.dumps({'params': params, 'receipt': None})
        journal.write_text(saved)
        peer(monkeypatch, lambda method, params: {'status': 'terminal', 'job': job,
                                                 'result': [True, 'document', 'answer', None]})
        scheduler_authority.reconcile_pending()
        assert executions.get_execution(execution['id'])['status'] == 'completed'
        assert not journal.exists()
        completed = jobs.get_job(job['id'])['repeat']['completed']
        journal.write_text(saved)
        scheduler_authority.reconcile_pending()
        assert jobs.get_job(job['id'])['repeat']['completed'] == completed
        assert executions.get_execution(execution['id'])['delivery_outcome'] == 'suppressed'


def test_definite_refusal_is_booked_and_journal_retired(tmp_path, monkeypatch):
    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='report', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job['id'], source='test')
        def call(method, params):
            if method == 'cron.submit':
                raise gateway_client.GatewayRPCError('invalid_workdir')
            assert method == 'cron.recover'
            return {'status': 'missing', 'result': None}
        peer(monkeypatch, call)
        result = scheduler_authority.run_canonical_job(job, execution_id=execution['id'])
        assert result[0] is False and 'invalid_workdir' in result[3]
        # Recovery must also finish a refusal if the scheduler exited before its normal tail.
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))
        scheduler_authority.reconcile_pending()
        assert executions.get_execution(execution['id'])['status'] == 'failed'
        assert jobs.get_job(job['id'])['state'] != 'paused'
        assert not scheduler_authority.journal_path(job['id'], execution['id']).exists()


def test_in_process_firer_keeps_its_row_journal_and_output(tmp_path, monkeypatch):
    """The in-gateway ticker fires on pool threads: a tick must not act for a firer still in flight
    in THIS process (770b5924a61's "never this process" fence), nor redo its side effects."""
    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='report', schedule='every 1h', deliver='local')
        fire = executions.create_execution(job['id'], source='test')['id']
        executions.mark_execution_running(fire)
        params = {'job_id': job['id'], 'request_id': fire, 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], fire)
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': {'x': 1}}))
        calls = []
        peer(monkeypatch, lambda method, params: calls.append(method) or {
            'status': 'terminal', 'job': job, 'result': [True, 'document', 'answer', None]})
        scheduler_authority.reconcile_pending()
        assert executions.get_execution(fire)['status'] == 'running'
        assert journal.exists() and calls == []
        assert not list(jobs._job_output_dir(job['id']).glob('*.md'))
        assert jobs.get_job(job['id'])['last_run_at'] is None
        # The firer's own tail still finishes its row with its real outcome.
        assert executions.finish_execution(fire, success=False, error='interrupted') is not None


def test_resume_survives_recovery_of_old_unknown_journal(tmp_path, monkeypatch):
    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='report', schedule='every 1h', deliver='local')
        params = {'job_id': job['id'], 'request_id': 'lost-fire', 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], 'lost-fire')
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': None}))
        peer(monkeypatch, lambda method, params: {'status': 'unknown', 'result': None})
        scheduler_authority.reconcile_pending()
        assert jobs.get_job(job['id'])['state'] == 'paused'
        jobs.resume_job(job['id'])
        scheduler_authority.reconcile_pending()
        assert jobs.get_job(job['id'])['enabled'] is True
        assert jobs.get_job(job['id'])['state'] == 'scheduled'
        assert journal.exists()  # uncertain work is observed, never submitted again


@pytest.mark.parametrize('initial', [{}, {'execution_id': None}])
def test_direct_retry_reuses_generated_fire_identity(monkeypatch, initial):
    requests = []
    def lose_reply(method, params):
        requests.append(params['request_id'])
        raise gateway_client.GatewayClientError('disconnected')
    peer(monkeypatch, lose_reply)
    job = {'id': 'direct-fire', **initial}
    for _ in range(2):
        with pytest.raises(scheduler_authority.CronExecutionUnknown):
            scheduler_authority.run_canonical_job(job)
    assert requests[0] == requests[1]


@pytest.mark.parametrize('answer', ['  \n', '[CRON_FAILURE]\nchild task failed'], ids=['blank', 'declared'])
def test_recovered_receipt_books_the_same_failure_verdicts_as_the_firer(tmp_path, monkeypatch, answer):
    """A blank answer and an agent-declared [CRON_FAILURE] fail the run on the ordinary tail;
    receipt recovery must not book the same result green (ok / delivery_queued -> ok)."""
    with jobs.use_cron_store(tmp_path / 'cron'):
        monkeypatch.setattr('cron.delivery_queue.DELIVERY_DB', tmp_path / 'deliveries.db')
        job = jobs.create_job(prompt='report', schedule='every 1h', deliver='telegram:1')
        execution = executions.create_execution(job['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))
        params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
        journal = scheduler_authority.journal_path(job['id'], execution['id'])
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text(json.dumps({'params': params, 'receipt': None}))
        peer(monkeypatch, lambda method, params: {'status': 'terminal', 'job': job,
                                                 'result': [True, 'document', answer, None]})
        scheduler_authority.reconcile_pending()
        saved = jobs.get_job(job['id'])
        assert (saved['last_status'], saved['failure_streak']) == ('error', 1)
        assert executions.get_execution(execution['id'])['status'] == 'failed'


def test_corrupt_journal_does_not_raise_or_consume_other_journals(tmp_path, monkeypatch, caplog):
    """Corrupt journal files (unparseable JSON) must not crash reconcile_pending or block
    processing of valid journals in the same directory. Regression for NameError on corrupt-only."""
    import logging
    with jobs.use_cron_store(tmp_path / 'cron'):
        job1 = jobs.create_job(prompt='valid', schedule='every 1h', deliver='local')
        job2 = jobs.create_job(prompt='corrupt', schedule='every 1h', deliver='local')
        execution = executions.create_execution(job1['id'], source='test')
        executions.mark_execution_running(execution['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, execution['id']))
        # Create a corrupt (invalid JSON) journal
        corrupt_journal = scheduler_authority.journal_path(job2['id'], 'corrupt-fire')
        corrupt_journal.parent.mkdir(parents=True, exist_ok=True)
        corrupt_journal.write_text('{not valid json')
        # Create a valid journal to ensure it still processes
        valid_params = {'job_id': job1['id'], 'request_id': execution['id'], 'extra_prompt': None}
        valid_journal = scheduler_authority.journal_path(job1['id'], execution['id'])
        valid_journal.parent.mkdir(parents=True, exist_ok=True)
        valid_journal.write_text(json.dumps({'params': valid_params, 'receipt': None}))
        peer(monkeypatch, lambda method, params: {'status': 'terminal', 'job': job1,
                                                 'result': [True, 'document', 'answer', None]})
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            scheduler_authority.reconcile_pending()
        # Corrupt journal must still exist (not deleted)
        assert corrupt_journal.exists()
        # Valid journal must be processed and unlinked
        assert not valid_journal.exists()
        # Must have logged a warning about the corrupt journal
        assert any('unparseable journal' in r.message for r in caplog.records if r.levelno == logging.WARNING)
        # Valid execution must be completed
        assert executions.get_execution(execution['id'])['status'] == 'completed'


def test_corrupt_journal_does_not_block_neighbour_completion(tmp_path, monkeypatch):
    """When a corrupt journal and a valid completable journal coexist, the valid one must
    still complete (unlink) despite the corrupt one. Corrupt journal is left in place for
    operator inspection or manual fix."""
    with jobs.use_cron_store(tmp_path / 'cron'):
        job1 = jobs.create_job(prompt='valid1', schedule='every 1h', deliver='local')
        job2 = jobs.create_job(prompt='valid2', schedule='every 1h', deliver='local')
        exec1 = executions.create_execution(job1['id'], source='test')
        exec2 = executions.create_execution(job2['id'], source='test')
        executions.mark_execution_running(exec1['id'])
        executions.mark_execution_running(exec2['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, exec1['id']))
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?', ('old-owner', 999999, exec2['id']))
        # Create a corrupt journal
        corrupt_journal = scheduler_authority.journal_path(job1['id'], 'corrupt-id')
        corrupt_journal.parent.mkdir(parents=True, exist_ok=True)
        corrupt_journal.write_text('{invalid')
        # Create valid journals
        params1 = {'job_id': job1['id'], 'request_id': exec1['id'], 'extra_prompt': None}
        params2 = {'job_id': job2['id'], 'request_id': exec2['id'], 'extra_prompt': None}
        journal1 = scheduler_authority.journal_path(job1['id'], exec1['id'])
        journal2 = scheduler_authority.journal_path(job2['id'], exec2['id'])
        journal1.parent.mkdir(parents=True, exist_ok=True)
        journal2.parent.mkdir(parents=True, exist_ok=True)
        journal1.write_text(json.dumps({'params': params1, 'receipt': None}))
        journal2.write_text(json.dumps({'params': params2, 'receipt': None}))
        def peer_callback(method, params):
            return {'status': 'terminal', 'job': (job1 if params['job_id'] == job1['id'] else job2),
                    'result': [True, 'document', 'answer', None]}
        peer(monkeypatch, peer_callback)
        scheduler_authority.reconcile_pending()
        # Corrupt journal must remain
        assert corrupt_journal.exists()
        # Both valid journals must be processed and unlinked
        assert not journal1.exists()
        assert not journal2.exists()
        # Both executions must be completed
        assert executions.get_execution(exec1['id'])['status'] == 'completed'
        assert executions.get_execution(exec2['id'])['status'] == 'completed'


@pytest.mark.parametrize('json_content,kind', [
    ('[1,2]', 'list'),
    ('42', 'int'),
    ('"str"', 'string'),
    ('null', 'null'),
    ('{not valid json', 'unparseable'),
], ids=lambda x: x[1])
def test_non_dict_json_records_do_not_crash_reconcile(tmp_path, monkeypatch, caplog, json_content, kind):
    """Non-dict JSON records (list, int, str, null) must be treated like unparseable records:
    warn once, leave file in place, and continue processing other journals."""
    with jobs.use_cron_store(tmp_path / 'cron'):
        job_valid = jobs.create_job(prompt='valid', schedule='every 1h', deliver='local')
        job_corrupt = jobs.create_job(prompt='corrupt', schedule='every 1h', deliver='local')
        exec_valid = executions.create_execution(job_valid['id'], source='test')
        executions.mark_execution_running(exec_valid['id'])
        with executions._transaction() as conn:
            conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?',
                        ('old-owner', 999999, exec_valid['id']))
        # Create a journal with non-dict JSON content
        corrupt_journal = scheduler_authority.journal_path(job_corrupt['id'], f'corrupt-{kind}')
        corrupt_journal.parent.mkdir(parents=True, exist_ok=True)
        corrupt_journal.write_text(json_content)
        # Create a valid completable journal to ensure it still processes
        valid_params = {'job_id': job_valid['id'], 'request_id': exec_valid['id'], 'extra_prompt': None}
        valid_journal = scheduler_authority.journal_path(job_valid['id'], exec_valid['id'])
        valid_journal.parent.mkdir(parents=True, exist_ok=True)
        valid_journal.write_text(json.dumps({'params': valid_params, 'receipt': None}))
        peer(monkeypatch, lambda method, params: {'status': 'terminal', 'job': job_valid,
                                                   'result': [True, 'document', 'answer', None]})
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            scheduler_authority.reconcile_pending()
        # Non-dict journal must remain (not deleted)
        assert corrupt_journal.exists()
        # Valid journal must be processed and unlinked
        assert not valid_journal.exists()
        # Must have logged a warning about the corrupt journal
        assert any('unparseable journal' in r.message for r in caplog.records if r.levelno == logging.WARNING)
        # Valid execution must be completed
        assert executions.get_execution(exec_valid['id'])['status'] == 'completed'


def test_reconcile_pending_bookkeeping_requires_active_scope(tmp_path, monkeypatch, caplog):
    """The bookkeeping seam (_save_compose_deliver) runs inside bind_profile_scope to ensure
    secret_scope.get_secret() does not raise UnscopedSecretError when multiplex_active is True.
    Test: positive leg with bound scope (get_secret safe), negative leg with no-op scope (UnscopedSecretError)."""
    from agent import secret_scope
    from cron import scheduler

    with jobs.use_cron_store(tmp_path / 'cron'):
        job = jobs.create_job(prompt='report', schedule='every 1h', deliver='local')

        # Set multiplex_active to trigger fail-closed behavior in get_secret
        secret_scope.set_multiplex_active(True)
        try:
            # Positive leg: with real bind_profile_scope
            execution = executions.create_execution(job['id'], source='test')
            executions.mark_execution_running(execution['id'])
            with executions._transaction() as conn:
                conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?',
                            ('old-owner', 999999, execution['id']))
            params = {'job_id': job['id'], 'request_id': execution['id'], 'extra_prompt': None}
            journal = scheduler_authority.journal_path(job['id'], execution['id'])
            journal.parent.mkdir(parents=True, exist_ok=True)
            journal.write_text(json.dumps({'params': params, 'receipt': None}))

            call_log = []
            def peer_callback(method, params):
                return {'status': 'terminal', 'job': job, 'result': [True, 'document', 'answer', None]}
            peer(monkeypatch, peer_callback)

            # Patch _save_compose_deliver to verify get_secret works inside the bound scope
            def patched_save_positive(delivery, fence, answer, output, **kwargs):
                val = secret_scope.get_secret('TEST_SECRET', 'default-val')
                call_log.append(('save_called', val))

            monkeypatch.setattr(scheduler, '_save_compose_deliver', patched_save_positive)

            caplog.clear()
            scheduler_authority.reconcile_pending()
            # Positive leg: journal must complete (unlink), execution marked completed
            assert not journal.exists(), "journal should be unlinked after successful reconcile"
            assert executions.get_execution(execution['id'])['status'] == 'completed'
            assert ('save_called', 'default-val') in call_log

            # Negative leg: recreate journal, patch bind_profile_scope to no-op
            execution2 = executions.create_execution(job['id'], source='test')
            executions.mark_execution_running(execution2['id'])
            with executions._transaction() as conn:
                conn.execute('UPDATE executions SET process_id=?,pid=? WHERE id=?',
                            ('old-owner', 999999, execution2['id']))
            params2 = {'job_id': job['id'], 'request_id': execution2['id'], 'extra_prompt': None}
            journal2 = scheduler_authority.journal_path(job['id'], execution2['id'])
            journal2.write_text(json.dumps({'params': params2, 'receipt': None}))

            # No-op scope context manager (does not bind scope, so get_secret will fail)
            from contextlib import contextmanager
            @contextmanager
            def noop_scope(home):
                assert home == get_hermes_home()
                yield

            call_log.clear()
            def patched_save_negative(delivery, fence, answer, output, **kwargs):
                # With multiplex_active=True and no scope bound, get_secret must raise UnscopedSecretError
                try:
                    secret_scope.get_secret('TEST_SECRET', 'default')
                    raise AssertionError('get_secret should raise UnscopedSecretError in negative leg')
                except secret_scope.UnscopedSecretError:
                    call_log.append('unscoped_error_caught')
                    raise  # Let this propagate to trigger the exception handler

            monkeypatch.setattr(scheduler_authority, 'bind_profile_scope', noop_scope)
            monkeypatch.setattr(scheduler, '_save_compose_deliver', patched_save_negative)

            caplog.clear()
            with caplog.at_level(logging.WARNING):
                scheduler_authority.reconcile_pending()
            # Negative leg: journal must NOT complete (still exists), recovery_attempts incremented
            assert journal2.exists(), "journal should remain after UnscopedSecretError"
            record2 = json.loads(journal2.read_text())
            assert record2['recovery_attempts'] == 1
            # Must have logged a warning about the failed recovery
            assert any('recovery deferred' in r.message for r in caplog.records if r.levelno == logging.WARNING)
            assert 'unscoped_error_caught' in call_log
        finally:
            secret_scope.set_multiplex_active(False)
