"""Local transport regressions; no VM, frozen asset writes or long waits."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location('p08_prepare', Path(__file__).with_name('prepare.py'))
prepare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare)


class UploadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def assets(self):
        (self.root / 'candidate').mkdir()
        (self.root / 'candidate' / 'archive.zip').write_bytes(b'a' * 128)
        (self.root / 'candidate' / 'unpacked.exe').write_bytes(b'b' * 257)
        for name in ('native.exe', 'publisher-policy.json', 'input.json'):
            (self.root / name).write_bytes(b'x')
        return self.root

    def test_zero_and_small_round_up(self):
        self.assertEqual(prepare.upload_seconds(0), 45)
        self.assertEqual(prepare.upload_seconds(1), 46)
        self.assertEqual(prepare.upload_seconds(65536), 46)
        self.assertEqual(prepare.upload_seconds(65537), 47)

    def test_original_180_second_defect(self):
        # Exact selected frozen Windows files observed by the coordinator.
        self.assertEqual(prepare.upload_seconds(14637984), 269)
        self.assertGreater(prepare.upload_seconds(14637984), 180)
        self.assertLessEqual(prepare.upload_seconds(14637984), 480)

    def test_large_and_exact_cap(self):
        self.assertEqual(prepare.upload_seconds(20 << 20), 365)
        self.assertEqual(prepare.upload_seconds(prepare.UPLOAD_MAX_BYTES), 480)

    def test_invalid_and_oversized_counts(self):
        for value in (-1, True, 1.5, float('inf'), float('nan'), 1 << 100, prepare.UPLOAD_MAX_BYTES + 1):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                prepare.upload_seconds(value)

    def test_actual_recursive_archive_and_binary_bytes(self):
        self.assets()
        sub = self.root / 'candidate' / 'nested'
        sub.mkdir()
        (sub / 'empty').touch()
        (sub / 'more').write_bytes(b'abc')
        self.assertEqual(prepare.staged_bytes(self.root / 'candidate'), 388)
        self.assertEqual(prepare.staged_bytes(sub / 'empty'), 0)
        self.assertEqual(prepare.staged_bytes(self.root / 'native.exe'), 1)

    def test_actual_large_sparse_file_cap_and_oversize(self):
        file = self.root / 'asset'
        with file.open('wb') as out:
            out.truncate(prepare.UPLOAD_MAX_BYTES)
        self.assertEqual(prepare.staged_bytes(file), prepare.UPLOAD_MAX_BYTES)
        with file.open('r+b') as out:
            out.truncate(prepare.UPLOAD_MAX_BYTES + 1)
        with self.assertRaisesRegex(RuntimeError, 'byte budget'):
            prepare.staged_bytes(file)

    def test_recursive_sum_is_bounded(self):
        self.assets()
        with mock.patch.object(prepare, 'UPLOAD_MAX_BYTES', 384):
            with self.assertRaisesRegex(RuntimeError, 'byte budget'):
                prepare.staged_bytes(self.root / 'candidate')

    def test_symlink_special_missing_and_entry_limits(self):
        (self.root / 'link').symlink_to(self.root)
        with self.assertRaisesRegex(RuntimeError, 'regular files'):
            prepare.staged_bytes(self.root / 'link')
        os.mkfifo(self.root / 'fifo')
        with self.assertRaisesRegex(RuntimeError, 'regular files'):
            prepare.staged_bytes(self.root / 'fifo')
        with self.assertRaises(FileNotFoundError):
            prepare.staged_bytes(self.root / 'missing')
        self.assets()
        with mock.patch.object(prepare, 'UPLOAD_MAX_ENTRIES', 2):
            with self.assertRaisesRegex(RuntimeError, 'entry budget'):
                prepare.staged_bytes(self.root / 'candidate')

    def test_empty_directory_counts_zero(self):
        self.assertEqual(prepare.staged_bytes(self.root), 0)

    def test_shared_monotonic_deadline_never_extended(self):
        with mock.patch.object(prepare.time, 'monotonic', return_value=100) as clock:
            budget = prepare.UploadBudget()
            self.assertEqual(budget.deadline, 700)
            self.assertEqual(budget.timeout(prepare.UPLOAD_MAX_BYTES), 480)
            clock.return_value = 655
            self.assertEqual(budget.timeout(0), 45)
            clock.return_value = 655.001
            with self.assertRaisesRegex(RuntimeError, 'remaining budget'):
                budget.timeout(0)
            clock.return_value = 700
            with self.assertRaises(RuntimeError):
                budget.check_complete()
            self.assertEqual(budget.deadline, 700)

    def test_remaining_budget_rejects_without_scp(self):
        self.assets()
        with mock.patch.object(prepare.time, 'monotonic', side_effect=[0, 601]), mock.patch.object(prepare, 'execute') as execute:
            with self.assertRaisesRegex(RuntimeError, 'remaining budget'):
                prepare.upload_assets(self.root, 'synthetic:/nonce/')
            execute.assert_not_called()

    def test_estimates_are_not_reserved_when_actual_transfers_are_fast(self):
        self.assets()
        for file in (self.root / 'native.exe', self.root / 'candidate' / 'archive.zip'):
            with file.open('r+b') as out:
                out.truncate(20 << 20)
        with mock.patch.object(prepare.time, 'monotonic', return_value=0), mock.patch.object(prepare, 'execute') as execute:
            prepare.upload_assets(self.root, 'synthetic:/nonce/')
        self.assertEqual(execute.call_count, 4)
        self.assertGreater(sum(call.kwargs['timeout'] for call in execute.call_args_list), 600)

    def test_four_exact_assets_use_actual_sizes_and_shared_deadline(self):
        self.assets()
        with mock.patch.object(prepare.time, 'monotonic', return_value=10), mock.patch.object(prepare, 'execute') as execute:
            prepare.upload_assets(self.root, 'synthetic:/nonce/')
        self.assertEqual(execute.call_count, 4)
        self.assertEqual([c.kwargs['timeout'] for c in execute.call_args_list], [46, 46, 46, 46])
        self.assertEqual([c.kwargs['deadline'] for c in execute.call_args_list], [610] * 4)
        self.assertIn('-r', execute.call_args_list[0].args[0])
        for call, name in zip(execute.call_args_list, ['candidate', 'native.exe', 'publisher-policy.json', 'input.json']):
            self.assertEqual(call.args[0][-2:], [str(self.root / name), 'synthetic:/nonce/'])

    def test_remaining_exhaustion_stops_next_upload(self):
        self.assets()
        now = [0]
        def transfer(*args, **kwargs):
            now[0] = 570
        with mock.patch.object(prepare.time, 'monotonic', side_effect=lambda: now[0]), mock.patch.object(prepare, 'execute', side_effect=transfer) as execute:
            with self.assertRaisesRegex(RuntimeError, 'remaining budget'):
                prepare.upload_assets(self.root, 'synthetic:/nonce/')
            self.assertEqual(execute.call_count, 1)

    def test_late_or_failed_upload_never_completes_or_retries(self):
        self.assets()
        now = [0]
        def late(*args, **kwargs):
            now[0] = 600
        for effect in (late, RuntimeError('partial upload')):
            now[0] = 0
            with mock.patch.object(prepare.time, 'monotonic', side_effect=lambda: now[0]), mock.patch.object(prepare, 'execute', side_effect=effect) as execute:
                with self.assertRaises(RuntimeError):
                    prepare.upload_assets(self.root, 'synthetic:/nonce/')
                self.assertEqual(execute.call_count, 1)


class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.threads = []
        self.targets = []
        original = threading.Thread
        def thread(*args, **kwargs):
            worker = original(*args, **kwargs)
            self.threads.append(worker)
            self.targets.append((kwargs['target'], kwargs['args']))
            return worker
        patch = mock.patch.object(prepare.threading, 'Thread', side_effect=thread)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.no_owned_workers)

    def no_owned_workers(self):
        self.assertEqual(prepare.ACTIVE_GROUPS, set())
        self.assertTrue(all(not worker.is_alive() for worker in self.threads))

    def run_child(self, script, **kwargs):
        return prepare.execute([sys.executable, '-c', script], destination=self.root / 'raw', **kwargs)

    def receipt(self):
        return json.loads((self.root / 'raw.command.json').read_bytes())

    def assert_dead_group(self, pid):
        # ps may briefly observe a killed descendant as a zombie; it cannot run.
        result = subprocess.run(['ps', '-o', 'stat=', '-g', str(pid)], capture_output=True, timeout=2)
        self.assertTrue(all(row.strip().startswith(b'Z') for row in result.stdout.splitlines()), result.stdout)

    def test_exact_binary_streams_exit_and_strict_receipt(self):
        with self.assertRaisesRegex(RuntimeError, 'exit 37'):
            self.run_child("import os;os.write(1,b'out\\x00\\xff');os.write(2,b'err\\x00\\xfe');raise SystemExit(37)", timeout=2)
        self.assertEqual((self.root / 'raw').read_bytes(), b'out\x00\xff')
        self.assertEqual((self.root / 'raw.stderr').read_bytes(), b'err\x00\xfe')
        receipt = self.receipt()
        self.assertEqual(receipt['exit'], 37)
        self.assertEqual(set(receipt), {'argv', 'cwd', 'exit', 'pid', 'started_unix', 'finished_unix', 'stdout_sha256', 'stderr_sha256', 'overflow', 'stdin_sha256', 'stdin_bytes'})
        self.assertEqual(receipt['stdout_sha256'], hashlib.sha256(b'out\x00\xff').hexdigest())
        for file in self.root.iterdir():
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_success_stdin_is_byte_exact(self):
        payload = bytes(range(256)) * 512
        self.assertEqual(self.run_child('import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())', stdin=payload, timeout=3), payload)
        self.assertEqual(self.receipt()['stdin_bytes'], len(payload))
        self.assertEqual((self.root / 'raw.stdin').read_bytes(), payload)

    def test_timeout_kills_group_and_joins_readers(self):
        start = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, 'TimeoutExpired'):
            self.run_child('import os,time;os.fork();os.write(1,b"ready");time.sleep(30)', timeout=0.3)
        self.assertLess(time.monotonic() - start, 3)
        self.assert_dead_group(self.receipt()['pid'])
        self.assertNotEqual(self.receipt()['exit'], 0)

    def test_blocked_stdin_obeys_timeout(self):
        start = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, 'TimeoutExpired'):
            self.run_child('import time;time.sleep(30)', stdin=b'x' * (1 << 20), timeout=0.2)
        self.assertLess(time.monotonic() - start, 3)
        self.assert_dead_group(self.receipt()['pid'])

    def test_real_signal_cancellation_cleans_and_never_succeeds(self):
        previous = signal.signal(signal.SIGTERM, prepare.terminate_owned)
        try:
            with self.assertRaisesRegex(RuntimeError, 'incomplete'):
                self.run_child('import os,signal,time;os.write(1,b"ready");os.kill(os.getppid(),signal.SIGTERM);time.sleep(30)', timeout=2)
        finally:
            signal.signal(signal.SIGTERM, previous)
        self.assert_dead_group(self.receipt()['pid'])
        self.assertNotEqual(self.receipt()['exit'], 0)
        with mock.patch.object(prepare.os, 'killpg') as kill:
            with self.assertRaises(RuntimeError):
                prepare.terminate_owned(signal.SIGTERM, None)
            kill.assert_not_called()

    def test_child_keeps_original_signal_mask(self):
        original = sorted(int(sig) for sig in signal.pthread_sigmask(signal.SIG_BLOCK, []))
        raw = self.run_child('import json,signal;print(json.dumps(sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK,[]))))', timeout=2)
        self.assertEqual(json.loads(raw), original)

    def test_cancel_during_spawn_is_deferred_until_cleanup_owner_exists(self):
        original = subprocess.Popen
        def launch(*args, **kwargs):
            child = original(*args, **kwargs)
            prepare.terminate_owned(signal.SIGTERM, None)
            return child
        with mock.patch.object(prepare.subprocess, 'Popen', side_effect=launch):
            with self.assertRaisesRegex(RuntimeError, 'incomplete'):
                self.run_child('import time;time.sleep(30)', timeout=2)
        self.assertFalse(prepare.SPAWNING)
        self.assertFalse(prepare.CANCELLATION_PENDING)
        self.assert_dead_group(self.receipt()['pid'])

    def test_timeout_cannot_turn_zero_exit_into_success(self):
        original = os.waitid
        def unknown(*args):
            # Observe a real child's unreaped zero exit, but simulate unknown
            # wait completion. Its later exact exit0 must not imply success.
            original(os.P_PID, args[1], os.WEXITED | os.WNOWAIT)
            raise subprocess.TimeoutExpired('synthetic', 0.01)
        with mock.patch.object(prepare.os, 'waitid', side_effect=unknown):
            with self.assertRaisesRegex(RuntimeError, 'TimeoutExpired'):
                self.run_child('pass', timeout=2)
        self.assertEqual(self.receipt()['exit'], 0)

    def test_group_signals_and_reader_failures_precede_reap(self):
        original_popen, original_kill = subprocess.Popen, os.killpg
        reaped = []
        signals = []
        def launch(*args, **kwargs):
            child = original_popen(*args, **kwargs)
            wait = child.wait
            def reap(*args, **kwargs):
                code = wait(*args, **kwargs)
                reaped.append(child.pid)
                return code
            child.wait = reap
            return child
        def kill(pid, sig):
            self.assertNotIn(pid, reaped, 'must never signal after leader was reaped')
            signals.append(pid)
            return original_kill(pid, sig)
        for reader_failure in (False, True):
            if reader_failure:
                for file in self.root.iterdir():
                    file.unlink()
            with mock.patch.object(prepare.subprocess, 'Popen', side_effect=launch), mock.patch.object(prepare.os, 'killpg', side_effect=kill):
                if reader_failure:
                    with mock.patch.object(prepare.select, 'select', side_effect=OSError('reader failed')):
                        with self.assertRaises(RuntimeError):
                            self.run_child('pass', timeout=2)
                else:
                    self.assertEqual(self.run_child('pass', timeout=2), b'')
                before = len(signals)
                for target, args in self.targets:
                    target(*args)  # Late closed-stream error cannot signal after reap.
                self.assertEqual(len(signals), before)
                if not reader_failure:
                    self.assertEqual(signals, [])
        self.assertEqual(len(reaped), 2)
        self.assertTrue(signals)

    def test_output_overflow_is_bounded_and_fails_closed(self):
        with mock.patch.object(prepare, 'MAX', 128):
            with self.assertRaises(RuntimeError):
                self.run_child('import os;os.write(1,b"x"*512)', timeout=2)
        self.assertEqual((self.root / 'raw').stat().st_size, 128)
        self.assertTrue(self.receipt()['overflow'])

    def test_permission_denied_group_cleanup_with_live_descendant_fails_closed(self):
        # Parent exits zero; its harmless child retains the pipe for0.5s.
        # Injected EPERM must never turn an incomplete group into completion.
        with mock.patch.object(prepare.os, 'killpg', side_effect=PermissionError('unproven group cleanup')):
            with self.assertRaisesRegex(RuntimeError, 'incomplete'):
                self.run_child('import os,time;pid=os.fork();time.sleep(0.5) if pid==0 else None', timeout=0.1)
        self.assertEqual(self.receipt()['exit'], 0)
        self.no_owned_workers()

    def test_missing_program_and_invalid_deadline_leave_no_ownership(self):
        with self.assertRaises(FileNotFoundError):
            prepare.execute([str(self.root / 'absent')], timeout=1)
        for timeout in (0, -1, float('inf'), float('nan')):
            with self.assertRaises(RuntimeError):
                prepare.execute([sys.executable, '-c', 'pass'], timeout=timeout)
        with self.assertRaisesRegex(RuntimeError, 'deadline exhausted'):
            prepare.execute([sys.executable, '-c', 'pass'], deadline=time.monotonic() - 1)

    def test_broken_stdin_and_leader_exit_with_open_descendant_pipe(self):
        with self.assertRaises(RuntimeError):
            self.run_child('import os;os.close(0)', stdin=b'x' * (1 << 20), timeout=2)
        self.no_owned_workers()
        # Separate destinations retain immutable receipts for both failures.
        for file in self.root.iterdir():
            file.unlink()
        with self.assertRaisesRegex(RuntimeError, 'incomplete') as caught:
            self.run_child('import os,time;pid=os.fork();time.sleep(30) if pid==0 else None', timeout=0.2)
        self.assertIn('pipes did not complete', str(caught.exception.__cause__))
        self.assert_dead_group(self.receipt()['pid'])

    def test_failed_upload_still_cleans_nonce_local_and_remote(self):
        cleanup = []
        def ssh(script, **kwargs):
            cleanup.append((script, kwargs))
        with self.assertRaisesRegex(RuntimeError, 'exit 19'):
            with prepare.owned_stage(ssh, r'C:\Temp\syt-p08-synthetic', self.root) as stage:
                (stage / 'partial').write_bytes(b'partial')
                prepare.execute([sys.executable, '-c', 'raise SystemExit(19)'], timeout=2)
        self.assertFalse((self.root / 'windows-stage').exists())
        self.assertEqual(len(cleanup), 1)
        self.assertEqual(cleanup[0][1]['timeout'], 40)
        self.assertIn('CreationDate -eq $birthOwned', cleanup[0][0])
        self.assertIn('syt-p08-synthetic', cleanup[0][0])
        self.assertEqual(json.loads((self.root / 'remote-cleanup.json').read_bytes())['complete'], True)

    def test_remote_cleanup_error_recorded_without_hiding_upload_failure(self):
        with self.assertRaisesRegex(RuntimeError, 'original partial'):
            with prepare.owned_stage(mock.Mock(side_effect=RuntimeError('cleanup failed')), r'C:\Temp\syt-p08-synthetic', self.root):
                raise RuntimeError('original partial')
        receipt = json.loads((self.root / 'remote-cleanup.json').read_bytes())
        self.assertFalse(receipt['complete'])
        self.assertEqual(receipt['original_error'], 'original partial')
        self.assertFalse((self.root / 'windows-stage').exists())

    def test_cleanup_failure_after_success_is_failure(self):
        with self.assertRaisesRegex(RuntimeError, 'cleanup failed'):
            with prepare.owned_stage(mock.Mock(side_effect=RuntimeError('cleanup failed')), r'C:\Temp\syt-p08-synthetic', self.root):
                pass
        self.assertFalse((self.root / 'windows-stage').exists())



class DefenderLateEventTests(unittest.TestCase):
    @staticmethod
    def sample(*events):
        return json.dumps({'schema_version': 1, 'events': [{'id': i, 'time': t, 'xml': '<x/>'} for i, t in events]}).encode()

    def run_capture(self, samples, limit=prepare.AV_SAMPLES):
        reads, sleeps = [], []
        def read(i):
            reads.append(i)
            return samples[min(i, len(samples) - 1)]
        result = prepare.capture_av(read, samples=limit, interval=7, sleep=sleeps.append)
        return result, reads, sleeps

    def test_late_action_is_captured_without_rerun(self):
        detect = (1116, 't1')
        result, reads, sleeps = self.run_capture([self.sample(detect), self.sample(detect, (1117, 't2')), self.sample(detect, (1117, 't2'))])
        self.assertEqual([e['id'] for e in result['events']], [1116, 1117])
        self.assertEqual(reads, [0, 1, 2])
        self.assertEqual(sleeps, [7, 7])

    def test_quiet_process_settles_after_one_repeat(self):
        result, reads, _ = self.run_capture([self.sample(), self.sample()])
        self.assertEqual(result['events'], [])
        self.assertEqual(reads, [0, 1])

    def test_unresolved_detection_is_bounded_and_kept(self):
        result, reads, sleeps = self.run_capture([self.sample((1116, 't1'))], limit=4)
        self.assertEqual(reads, [0, 1, 2, 3])
        self.assertEqual(len(sleeps), 3)
        self.assertEqual([e['id'] for e in result['events']], [1116])

    def test_read_failure_is_not_retried(self):
        read = mock.Mock(side_effect=RuntimeError('ssh failed'))
        with self.assertRaisesRegex(RuntimeError, 'ssh failed'):
            prepare.capture_av(read, sleep=lambda _: None)
        self.assertEqual(read.call_count, 1)


if __name__ == '__main__':
    unittest.main()
