#!/usr/bin/env python3
"""Run the single explicitly opted-in real observation; never used by SDK waves.

All output is bounded private development evidence. Session grants remain in the
owned target fixture and are removed before sealing. This is not a platform API.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import time
import signal
import sys
sys.dont_write_bytecode = True
from supervisor import supervise

MAX = 16 * 1024 * 1024
ARGV = ['go', 'test', '-count=1', './tests/native', '-run', '^TestP08LongSession$', '-timeout=5h']

def digest(data):
    return hashlib.sha256(data).hexdigest()

def write_new(path, value):
    data = json.dumps(value, separators=(',', ':'), ensure_ascii=False).encode()
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())

def wall():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')

def private(path):
    p = pathlib.Path(path)
    info = p.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise ValueError('protected current-user file required')
    return p.read_bytes()

def snapshot(root):
    raw = subprocess.check_output(['git', 'ls-files', '-c', '-o', '--exclude-standard', '-z'], cwd=root)
    entries = []
    for name in sorted(set(x.decode() for x in raw.split(b'\0') if x)):
        p = pathlib.Path(root, name)
        if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX:
            raise ValueError('source snapshot boundary')
        entries.append(dict(path=name, sha256=digest(p.read_bytes()), mode=stat.S_IMODE(p.stat().st_mode)))
    return entries

def cleanup_failed_runtime(config, output, input_sha):
    path = output / 'runtime-owner.json'
    if not path.exists():
        return
    owner = json.loads(private(path))
    expected = 'syt-p08-soak-' + config['run_id'][:16]
    if owner['schema_version'] != 1 or owner['run_id'] != config['run_id'] or owner['input_sha256'] != input_sha or owner['label'] != expected or owner['container'] != expected + '-product' or owner['volume'] != expected + '-state' or owner['network'] != expected + '-network':
        raise ValueError('failure cleanup ownership mismatch')
    pid, birth = owner['process']['pid'], owner['process']['birth']
    def alive():
        p = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'lstart='], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2)
        return p.returncode == 0 and p.stdout.decode().strip() == birth
    if alive():
        os.kill(pid, signal.SIGTERM)
    until = time.monotonic() + 45
    while alive() and time.monotonic() < until:
        time.sleep(.1)
    if alive():
        os.kill(pid, signal.SIGKILL)
    parent_pid, parent_birth = owner['parent_pid'], owner['parent_birth']
    parent = subprocess.run(['/bin/ps', '-p', str(parent_pid), '-o', 'lstart='], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2)
    if parent.returncode == 0 and parent.stdout.decode().strip() == parent_birth:
        # The runtime's direct Go supervisor can outlive a cancelled native
        # wrapper; signal only this independently birth-verified owned process.
        os.kill(parent_pid, signal.SIGTERM)
    # Exact nonce names plus an independent runtime label check. No broad prune.
    probe = subprocess.run(['docker', 'inspect', '--format', '{{index .Config.Labels "syt.acceptance"}}', owner['container']], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
    if probe.returncode == 0:
        if probe.stdout.decode().strip() != expected:
            raise ValueError('Docker cleanup owner label mismatch')
        subprocess.run(['docker', 'rm', '-f', owner['container']], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
    probe = subprocess.run(['docker', 'volume', 'inspect', '--format', '{{index .Labels "syt.acceptance"}}', owner['volume']], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
    if probe.returncode == 0:
        if probe.stdout.decode().strip() != expected:
            raise ValueError('Docker volume cleanup owner label mismatch')
        subprocess.run(['docker', 'volume', 'rm', owner['volume']], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)

    probe = subprocess.run(['docker', 'network', 'inspect', '--format', '{{index .Labels "syt.acceptance"}}', owner['network']], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
    if probe.returncode == 0:
        if probe.stdout.decode().strip() != expected:
            raise ValueError('Docker network cleanup owner label mismatch')
        subprocess.run(['docker', 'network', 'rm', owner['network']], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', required=True)
    parser.add_argument('--root', required=True)
    args = parser.parse_args()
    os.umask(0o022)
    raw = private(args.input)
    config = json.loads(raw)
    root = os.path.realpath(args.root)
    output = pathlib.Path(config['output_directory'])
    info = output.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise ValueError('private owned output required')
    owner = json.loads(private(output / 'owner-marker.json'))
    if config['mode'] != 'real' or config['original_root'] != root or owner['purpose'] != 'p08-long-run' or owner['owner_token'] != config['owner_token'] or os.path.realpath(args.input) != str(output / 'input.json') or os.getenv('SYT_P08_SOAK_SMOKE'):
        raise ValueError('actual input/owner/explicit root boundary')
    entries = snapshot(root)
    encoded = json.dumps(entries, separators=(',', ':'), ensure_ascii=False).encode()
    if digest(encoded) != config['harness_sha256']:
        raise ValueError('source changed before actual launch')
    write_new(output / 'source-snapshot.json', entries)
    env = {k: v for k, v in os.environ.items() if not k.startswith('SYT_') and k not in ('GOFLAGS', 'NODE_OPTIONS', 'NPM_TOKEN')}
    env.update(GOFLAGS='-json', SYT_P08_REAL_LONG_RUN='1', SYT_P08_LONG_RUN_INPUT=args.input, PYTHONDONTWRITEBYTECODE='1')
    start_wall, start_ns = wall(), time.monotonic_ns()
    receipt = dict(schema_version=1, input_sha256=digest(raw), run_id=config['run_id'], argv=ARGV, cwd=root, pid=-1, birth='', started=start_wall, finished='', monotonic_nanoseconds=0, exit_status=-1, stdout_sha256='', stderr_sha256='', completed=False, goflags='-json', real_run_opt_in='1', input_path=args.input)
    def on_started(proc):
        birth = subprocess.check_output(['/bin/ps', '-p', str(proc.pid), '-o', 'lstart='], timeout=3).decode().strip()
        receipt.update(pid=proc.pid, birth=birth)
        write_new(output / 'launch-start.json', receipt)
    with open(os.open(output / 'original.stdout', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stdout, open(os.open(output / 'original.stderr', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stderr:
        result = supervise(ARGV, cwd=root, env=env, stdout=stdout, stderr=stderr, timeout=5*3600, limit=MAX, on_started=on_started)
    code, failed = result['exit_status'], result['failure'] is not None
    receipt.update(finished=wall(), monotonic_nanoseconds=time.monotonic_ns() - start_ns, exit_status=code, stdout_sha256=result['stdout_sha256'], stderr_sha256=result['stderr_sha256'], completed=not failed)
    write_new(output / 'launch.json', receipt)
    if code or failed:
        cleanup_failed_runtime(config, output, digest(raw))
        raise SystemExit(1)
    # Closed evidence set; runtime secrets/temporary directories must be gone.
    required = {'input.json', 'owner-marker.json', 'proof.json', 'checkpoints.jsonl', 'launch.json', 'launch-start.json', 'original.stdout', 'original.stderr', 'runtime.stdout', 'runtime.stderr', 'supervision.json', 'runtime-inspect.json', 'docker-stdio-0.stdout', 'docker-stdio-0.stderr', 'docker-stdio-1.stdout', 'docker-stdio-1.stderr', 'docker-events.jsonl', 'cleanup.json', 'source-snapshot.json', 'runtime-owner.json', 'network-before.json', 'network-disconnected.json', 'network-after.json', 'network-loss.json'}
    if set(p.name for p in output.iterdir()) != required:
        raise ValueError('original evidence inventory incomplete or unbounded')
    seal = {name: digest(private(output / name)) for name in sorted(required)}
    write_new(output / 'seal.json', seal)

if __name__ == '__main__':
    main()
