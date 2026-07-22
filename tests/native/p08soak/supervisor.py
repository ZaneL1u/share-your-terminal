"""Bounded POSIX command owner; the leader remains unreaped while signaling.

This owns inherited process groups, not adversarial processes that escape them.
The product fixture separately owns its target groups and Docker resources.
"""
import hashlib
import math
import os
import select
import signal
import subprocess
import threading
import time


def supervise(argv, *, cwd, env, stdout, stderr, timeout, limit, on_started, cleanup_seconds=5):
    if not math.isfinite(timeout) or timeout <= 0 or limit <= 0 or cleanup_seconds <= 0:
        raise ValueError('invalid supervisor policy')
    if not all(hasattr(os, n) for n in ('waitid', 'P_PID', 'WNOWAIT', 'WEXITED', 'WNOHANG')):
        raise RuntimeError('unreaped process observation unavailable')
    cancelled = threading.Event()
    old_handlers = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            old_handlers[sig] = signal.signal(sig, lambda *_: cancelled.set())
    proc = None
    workers = []
    readers_done = threading.Event()
    overflow = threading.Event()
    errors = []
    started_ns = time.monotonic_ns()
    deadline = time.monotonic() + timeout
    totals = [0, 0]
    hashes = [hashlib.sha256(), hashlib.sha256()]
    failure = None

    def drain(source, sink, index):
        try:
            os.set_blocking(source.fileno(), False)
            while not readers_done.is_set():
                if not select.select([source], [], [], .02)[0]:
                    continue
                chunk = os.read(source.fileno(), 65536)
                if not chunk:
                    return
                room = max(0, limit - totals[index])
                retained = chunk[:room]
                sink.write(retained)
                sink.flush()
                hashes[index].update(retained)
                totals[index] += len(chunk)
                if totals[index] > limit:
                    overflow.set()
                    return
        except BaseException as exc:
            errors.append(type(exc).__name__)
        finally:
            source.close()

    try:
        # The cancellation handler only sets an event during Popen; it cannot
        # abandon a just-created child before this try/finally owns its PID.
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        on_started(proc)
        if cancelled.is_set():
            raise RuntimeError('cancelled during spawn')
        workers = [threading.Thread(target=drain, args=(proc.stdout, stdout, 0)),
                   threading.Thread(target=drain, args=(proc.stderr, stderr, 1))]
        for worker in workers:
            worker.start()
        exited_at = None
        while True:
            if cancelled.is_set():
                raise RuntimeError('cancelled')
            if overflow.is_set():
                raise RuntimeError('output limit exceeded')
            if errors:
                raise RuntimeError('reader failed')
            now = time.monotonic()
            if now >= deadline:
                raise RuntimeError('command deadline exceeded')
            # WNOWAIT prevents PID/PGID reuse until all group signals and reader
            # cleanup finish. Never call Popen.poll/wait from this loop.
            exited = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if exited is not None:
                if exited_at is None:
                    exited_at = now
                if all(not w.is_alive() for w in workers):
                    break
                if now - exited_at > min(1, cleanup_seconds / 2):
                    raise RuntimeError('leader exited but descendant held pipe')
            time.sleep(.02)
    except BaseException as exc:
        failure = type(exc).__name__ + ': ' + str(exc)
    finally:
        # All signaling happens before the sole reaping call. A zombie leader
        # reserves the numeric identity even when descendants hold its pipes.
        if proc is not None:
            def signal_group(sig):
                nonlocal failure
                try:
                    os.killpg(proc.pid, sig)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    # Darwin returns EPERM for a group containing only its
                    # unreaped zombie. Verify there are no live group members;
                    # never swallow a real inability to signal a live process.
                    try:
                        listing = subprocess.run(['/bin/ps', '-axo', 'pgid=,state='], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2)
                    except BaseException as exc:
                        failure = failure or 'owned group observation failed: ' + type(exc).__name__
                        return
                    live = any(len(line.split()) >= 2 and line.split()[0] == str(proc.pid) and not line.split()[1].startswith('Z') for line in listing.stdout.decode().splitlines())
                    if listing.returncode or live:
                        failure = failure or 'live owned group signaling denied'
                except BaseException as exc:
                    failure = failure or 'owned group signal failure: ' + type(exc).__name__
            signal_group(signal.SIGTERM)
            until = time.monotonic() + min(.3, cleanup_seconds / 4)
            while time.monotonic() < until:
                time.sleep(.01)
            signal_group(signal.SIGKILL)
            readers_done.set()
            until = time.monotonic() + cleanup_seconds
            for worker in workers:
                if worker.ident is not None:
                    worker.join(max(0, until - time.monotonic()))
            if any(w.is_alive() for w in workers):
                failure = failure or 'reader cleanup exceeded bound'
            # No callback, signal handler or reader may signal this group after
            # this point; wait releases its identity only now.
            try:
                proc.wait(timeout=max(.1, until - time.monotonic()))
            except subprocess.TimeoutExpired:
                failure = failure or 'unreaped leader cleanup exceeded bound'
            for source in (proc.stdout, proc.stderr):
                if source is not None and not source.closed:
                    source.close()
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
        for sink in (stdout, stderr):
            sink.flush()
            os.fsync(sink.fileno())
    return dict(pid=proc.pid if proc is not None else -1,
                exit_status=proc.returncode if proc is not None else -1,
                monotonic_nanoseconds=time.monotonic_ns() - started_ns,
                stdout_sha256=hashes[0].hexdigest(), stderr_sha256=hashes[1].hexdigest(),
                failure=failure, stdout_bytes=min(totals[0], limit), stderr_bytes=min(totals[1], limit))
