import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from supervisor import supervise

class SupervisorTest(unittest.TestCase):
    def run_child(self, code, *, timeout=.4, limit=4096, callback=lambda proc: None):
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            started = time.monotonic()
            result = supervise([sys.executable, '-c', code], cwd=os.getcwd(), env=os.environ.copy(), stdout=out, stderr=err, timeout=timeout, limit=limit, on_started=callback, cleanup_seconds=1)
            self.assertLess(time.monotonic() - started, 4)
            out.seek(0);err.seek(0)
            return result, out.read(), err.read()

    def test_exact_output_and_status(self):
        r, out, err = self.run_child("import os;os.write(1,bytes([0,255])+b'OUT');os.write(2,bytes([0,254])+b'ERR');raise SystemExit(37)")
        self.assertIsNone(r['failure']);self.assertEqual(r['exit_status'], 37)
        self.assertEqual(out, b'\0\xffOUT');self.assertEqual(err,b'\0\xfeERR')

    def test_timeout_ignores_term(self):
        r, _, _ = self.run_child('import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(30)')
        self.assertIn('deadline',r['failure']);self.assertEqual(r['exit_status'],-signal.SIGKILL)

    def test_descendant_holds_pipe_and_leader_exits(self):
        code="import subprocess,sys;subprocess.Popen([sys.executable,'-c','import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(30)'])"
        r, _, _ = self.run_child(code, timeout=2)
        self.assertIn('descendant held pipe',r['failure']);self.assertEqual(r['exit_status'],0)

    def test_metadata_failure_cleanup(self):
        seen=[]
        def fail(proc):
            seen.append(proc.pid)
            raise RuntimeError('metadata unavailable')
        r, _, _ = self.run_child('import time;time.sleep(30)',callback=fail)
        self.assertIn('metadata unavailable',r['failure']);self.assertIsNotNone(r['exit_status'])
        with self.assertRaises(ProcessLookupError):os.kill(seen[0],0)

    def test_overflow_bound(self):
        r, out, _ = self.run_child("import os,time;os.write(1,b'x'*100000);time.sleep(30)",limit=128)
        self.assertIn('output limit',r['failure']);self.assertEqual(len(out),128)

    def test_signal_cancellation_and_handler_restore(self):
        old=signal.getsignal(signal.SIGTERM)
        timer=threading.Timer(.1,lambda:os.kill(os.getpid(),signal.SIGTERM));timer.start()
        try:r,_,_=self.run_child('import time;time.sleep(30)',timeout=5)
        finally:timer.join()
        self.assertIn('cancelled',r['failure']);self.assertEqual(signal.getsignal(signal.SIGTERM),old)

    def test_cancel_during_spawn_registration(self):
        def callback(proc):os.kill(os.getpid(),signal.SIGTERM)
        r,_,_=self.run_child('import time;time.sleep(30)',callback=callback)
        self.assertIn('cancelled during spawn',r['failure'])

    def test_invalid_policy_does_not_spawn(self):
        with tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
            with self.assertRaises(ValueError):supervise([sys.executable,'-c','pass'],cwd=os.getcwd(),env=os.environ.copy(),stdout=out,stderr=err,timeout=float('nan'),limit=12,on_started=lambda p:None)

if __name__=='__main__':unittest.main()
