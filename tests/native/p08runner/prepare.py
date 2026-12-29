#!/usr/bin/env python3
"""Bounded native execution transport; product assets are copied byte-for-byte."""
import base64
from contextlib import contextmanager
import math
import select
import stat
import hashlib
import json
import os
import ntpath
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import signal
import threading

MAX = 16 << 20
PACKAGE = 'github.com/ZaneL1u/share-your-terminal/tests/native'
ARGS = ['-test.v=test2json', '-test.run=^TestP08NativeHost$', '-test.timeout=15m']


def write(path, value):
    raw = json.dumps(value, ensure_ascii=False, indent=2).encode() + b'\n'
    with open(path, 'xb') as out:
        os.chmod(path, 0o600)
        out.write(raw)


COMMAND_DIR = None
COMMAND_NUMBER = 0
ACTIVE_GROUPS = set()
SPAWNING = False
CANCELLATION_PENDING = False

# Development-only upload policy: uncompressed selected file bytes, not wire
# compression guesses. Reject a transfer that cannot fit its conservative bound.
UPLOAD_BYTES_PER_SECOND = 64 * 1024
UPLOAD_HANDSHAKE_SECONDS = 45
UPLOAD_MAX_SECONDS = 480
UPLOAD_TOTAL_SECONDS = 600
UPLOAD_MAX_BYTES = (UPLOAD_MAX_SECONDS - UPLOAD_HANDSHAKE_SECONDS) * UPLOAD_BYTES_PER_SECOND
UPLOAD_MAX_ENTRIES = 4096
CLEANUP_SECONDS = 5


def staged_bytes(path):
    """Count only bounded regular files; never follow links or special files."""
    pending, total, entries = [Path(path)], 0, 0
    while pending:
        current = pending.pop()
        entries += 1
        if entries > UPLOAD_MAX_ENTRIES:
            raise RuntimeError('upload entry budget exceeded')
        info = current.lstat()
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
            if total > UPLOAD_MAX_BYTES:
                raise RuntimeError('upload byte budget exceeded')
        elif stat.S_ISDIR(info.st_mode):
            with os.scandir(current) as children:
                for child in children:
                    if entries + len(pending) >= UPLOAD_MAX_ENTRIES:
                        raise RuntimeError('upload entry budget exceeded')
                    pending.append(Path(child.path))
        else:
            raise RuntimeError('upload requires regular files and directories')
    return total


def upload_seconds(byte_count):
    if type(byte_count) is not int or not 0 <= byte_count <= UPLOAD_MAX_BYTES:
        raise RuntimeError('upload byte budget invalid')
    return UPLOAD_HANDSHAKE_SECONDS + (byte_count + UPLOAD_BYTES_PER_SECOND - 1) // UPLOAD_BYTES_PER_SECOND


class UploadBudget:
    def __init__(self):
        self.deadline = time.monotonic() + UPLOAD_TOTAL_SECONDS

    def timeout(self, byte_count):
        required = upload_seconds(byte_count)
        remaining = self.deadline - time.monotonic()
        if not math.isfinite(remaining) or remaining < required:
            raise RuntimeError('upload group remaining budget insufficient')
        return min(required, UPLOAD_MAX_SECONDS, remaining)

    def check_complete(self):
        if time.monotonic() >= self.deadline:
            raise RuntimeError('upload group budget exhausted')


def upload_assets(local_stage, destination):
    names = ['candidate', 'native.exe', 'publisher-policy.json', 'input.json']
    budget = UploadBudget()
    sizes = [(name, staged_bytes(local_stage / name)) for name in names]
    for name, size in sizes:
        recursive = ['-r'] if name == 'candidate' else []
        execute(['scp', '-q', '-C', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
                 *recursive, str(local_stage / name), destination], timeout=budget.timeout(size), deadline=budget.deadline)
        budget.check_complete()


def terminate_owned(signum, frame):
    global CANCELLATION_PENDING
    if SPAWNING:
        CANCELLATION_PENDING = True
        return
    # execute owns kill/wait/join even when the signal interrupts stdin or wait.
    # Never signal cached numeric PIDs from an earlier command's failure path.
    raise RuntimeError('producer canceled; owned command cleanup required')


def execute(argv, *, env=None, stdin=None, timeout=1000, destination=None, deadline=None):
    global COMMAND_NUMBER, SPAWNING, CANCELLATION_PENDING
    if not math.isfinite(timeout) or timeout <= 0:
        raise RuntimeError('subprocess timeout invalid')
    COMMAND_NUMBER += 1
    if destination is None and COMMAND_DIR is not None:
        destination = COMMAND_DIR / f'command-{COMMAND_NUMBER:03d}.raw'
    started = time.time()
    command_deadline = time.monotonic() + timeout
    deadline = command_deadline if deadline is None else min(command_deadline, deadline)
    if not math.isfinite(deadline) or deadline <= time.monotonic():
        raise RuntimeError('subprocess deadline exhausted')
    if stdin is not None and len(stdin) > MAX:
        raise RuntimeError('subprocess input budget exceeded')
    if not all(hasattr(os, name) for name in ('waitid', 'P_PID', 'WNOWAIT', 'WEXITED', 'WNOHANG')):
        raise RuntimeError('unreaped subprocess observation unavailable')
    failure = None
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        group_lock = threading.Lock()
        group_owned = True
        overflow, stop = threading.Event(), threading.Event()
        reader_errors = []
        workers = []
        # Defer the Python handler only: an OS signal mask would be inherited
        # by exec and silently change SSH cancellation semantics.
        SPAWNING = True
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=env, start_new_session=True)
            ACTIVE_GROUPS.add(proc.pid)
        except BaseException:
            SPAWNING = False
            CANCELLATION_PENDING = False
            raise

        def kill_group():
            with group_lock:
                if group_owned:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass


        def drain(stream, sink):
            total = 0
            try:
                os.set_blocking(stream.fileno(), False)
                while not stop.is_set():
                    if not select.select([stream], [], [], 0.05)[0]:
                        continue
                    chunk = os.read(stream.fileno(), 65536)
                    if not chunk:
                        break
                    sink.write(chunk[:max(0, MAX - total)])
                    total += len(chunk)
                    if total > MAX:
                        overflow.set()
                        kill_group()
            except BaseException as exc:
                reader_errors.append(exc)
                try:
                    kill_group()
                except BaseException as cleanup_error:
                    reader_errors.append(cleanup_error)
            finally:
                stream.close()

        try:
            SPAWNING = False
            if CANCELLATION_PENDING:
                CANCELLATION_PENDING = False
                raise RuntimeError('producer canceled during command spawn')
            workers = [threading.Thread(target=drain, args=(proc.stdout, out)),
                       threading.Thread(target=drain, args=(proc.stderr, err))]
            for worker in workers:
                worker.start()
            # Nonblocking writes include blocked stdin in the same deadline.
            os.set_blocking(proc.stdin.fileno(), False)
            payload = memoryview(stdin or b'')
            while payload:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                if select.select([], [proc.stdin], [], min(0.05, remaining))[1]:
                    try:
                        payload = payload[os.write(proc.stdin.fileno(), payload[:65536]):]
                    except BlockingIOError:
                        continue
            proc.stdin.close()
            # Observe exit WITHOUT reaping: the zombie leader reserves its PID
            # until all reader/group signals finish. Popen.wait/poll would make
            # subsequent numeric PGID signals vulnerable to PID reuse.
            while os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                stop.wait(min(0.02, remaining))
            # A successful leader with descendants holding pipes is incomplete.
            for worker in workers:
                worker.join(timeout=max(0, min(CLEANUP_SECONDS, deadline - time.monotonic())))
            if any(worker.is_alive() for worker in workers):
                raise RuntimeError('subprocess pipes did not complete')
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(argv, timeout)
        except BaseException as exc:
            failure = exc
        finally:
            # Failure cleanup signals only while the unreaped leader reserves
            # its identity. Completed commands need no additional numeric signal.
            try:
                if failure is not None or reader_errors or overflow.is_set():
                    kill_group()
            except BaseException as exc:
                failure = failure or exc
            finally:
                cleanup_deadline = time.monotonic() + CLEANUP_SECONDS
                stop.set()
                for worker in workers:
                    if worker.ident is not None:
                        worker.join(timeout=max(0, cleanup_deadline - time.monotonic()))
                if any(worker.is_alive() for worker in workers):
                    failure = RuntimeError('subprocess pipe cleanup exceeded budget')
                # Revoke signaling before the only reaping call, even if a
                # reader failed to join. No late reader can signal a reused ID.
                with group_lock:
                    group_owned = False
                try:
                    proc.wait(timeout=CLEANUP_SECONDS)
                except BaseException as exc:
                    failure = failure or exc
                finally:
                    try:
                        for stream in (proc.stdin, proc.stdout, proc.stderr):
                            stream.close()
                    finally:
                        ACTIVE_GROUPS.discard(proc.pid)
        out.seek(0); data = out.read(MAX)
        err.seek(0); errors = err.read(MAX)
    if destination:
        Path(destination).write_bytes(data)
        os.chmod(destination, 0o600)
        Path(str(destination) + '.stderr').write_bytes(errors)
        os.chmod(str(destination) + '.stderr', 0o600)
        write(str(destination) + '.command.json', {
            'argv': argv, 'cwd': str(Path.cwd()), 'exit': proc.returncode, 'pid': proc.pid,
            'started_unix': started, 'finished_unix': time.time(),
            'stdout_sha256': hashlib.sha256(data).hexdigest(),
            'stderr_sha256': hashlib.sha256(errors).hexdigest(),
            'overflow': overflow.is_set(), 'stdin_sha256': hashlib.sha256(stdin or b'').hexdigest(), 'stdin_bytes': len(stdin or b'')})
        if stdin:
            Path(str(destination) + '.stdin').write_bytes(stdin)
            os.chmod(str(destination) + '.stdin', 0o600)
    if failure is not None:
        raise RuntimeError('subprocess incomplete: ' + type(failure).__name__) from failure
    if reader_errors:
        raise RuntimeError('subprocess reader failed') from reader_errors[0]
    if overflow.is_set():
        raise RuntimeError('subprocess output budget exceeded')
    if proc.returncode:
        raise RuntimeError(f'{Path(argv[0]).name} exit {proc.returncode}; stderr sha256 {hashlib.sha256(errors).hexdigest()}')
    return data


def quote(value):
    return "'" + value.replace("'", "''") + "'"


def launch_script(stage, binary, arguments, prefix, timeout=930):
    # No cmd.exe parsing, PowerShell Start-Process argument joining or text
    # redirection: drain the child's byte streams concurrently into owned files.
    copier = "public static class SytP08Copy { public static System.Threading.Tasks.Task Copy(System.IO.Stream input, System.IO.Stream output) { return System.Threading.Tasks.Task.Run(() => { var b=new byte[16384]; long n=0; int k; while((k=input.Read(b,0,b.Length))>0) { var keep=(int)System.Math.Min(k,16777216-n); if(keep>0)output.Write(b,0,keep); n+=k; if(n>16777216)throw new System.IO.InvalidDataException(\"native output exceeded\"); } output.Flush(); }); } }"
    return ("$ErrorActionPreference='Stop';Add-Type -TypeDefinition " + quote(copier) + ";$d=" + quote(stage) + ";$bin=" + quote(binary) +
            ";$p=New-Object Diagnostics.Process;$p.StartInfo.FileName=$bin;"
            "$p.StartInfo.Arguments=" + quote(' '.join(arguments)) + ";$p.StartInfo.WorkingDirectory=$d;"
            "$p.StartInfo.UseShellExecute=$false;$p.StartInfo.RedirectStandardOutput=$true;"
            "$p.StartInfo.RedirectStandardError=$true;$p.StartInfo.CreateNoWindow=$true;"
            "$o=[IO.File]::Create((Join-Path $d " + quote(prefix+'.raw') + "));"
            "$e=[IO.File]::Create((Join-Path $d " + quote(prefix+'.stderr') + "));"
            "$started=[DateTime]::UtcNow.ToString('o');$ok=$false;try{"
            "if(-not $p.Start()){throw 'native start failed'};$pidOwned=$p.Id;$birth=$p.StartTime.ToUniversalTime().ToString('o');"
            "$a=[SytP08Copy]::Copy($p.StandardOutput.BaseStream,$o);$b=[SytP08Copy]::Copy($p.StandardError.BaseStream,$e);"
            "$limit=[DateTime]::UtcNow.AddSeconds(" + str(timeout) + ");"
            "while(-not $p.WaitForExit(100)){if([DateTime]::UtcNow -gt $limit -or $a.IsFaulted -or $b.IsFaulted){throw 'native budget exceeded'}};"
            "if(-not $a.Wait(5000) -or -not $b.Wait(5000)){throw 'native stream join exceeded'};"
            "if($o.Length -gt 16777216 -or $e.Length -gt 16777216){throw 'native output exceeded'};$code=$p.ExitCode;$ok=$true"
            "}finally{if(-not $ok -and $pidOwned){& $env:SystemRoot\\System32\\taskkill.exe /PID $pidOwned /T /F 2>$null|Out-Null;$null=$p.WaitForExit(5000)};"
            "if($a -and $b){try{$null=[Threading.Tasks.Task]::WhenAll([Threading.Tasks.Task[]]@($a,$b)).Wait(5000)}catch{}};$o.Dispose();$e.Dispose();"
            "$receipt=[ordered]@{pid=$pidOwned;birth=$birth;started=$started;finished=[DateTime]::UtcNow.ToString('o');"
            "exit=$code;complete=$ok;executable=$bin;native_sha256_before=$sytMeasuredNativeSHA;input_sha256_before=$sytMeasuredInputSHA;arguments=" + quote(' '.join(arguments)) + ";cwd=$d};"
            "[IO.File]::WriteAllText((Join-Path $d " + quote(prefix+'.process.json') + "),($receipt|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)));$p.Dispose()};[Console]::Write($code)")


@contextmanager
def owned_stage(ssh, stage, out):
    local_stage = out / 'windows-stage'
    original_failure = None
    created = False
    try:
        local_stage.mkdir(mode=0o700)
        created = True
        yield local_stage
    except BaseException as exc:
        original_failure = exc
        raise
    finally:
        try:
            ssh("$ErrorActionPreference='Stop';$d=" + quote(stage) + ";$owned=@(Get-CimInstance Win32_Process|Where-Object{$_.ExecutablePath -and $_.ExecutablePath.StartsWith($d,[StringComparison]::OrdinalIgnoreCase)});foreach($p in $owned){$idOwned=$p.ProcessId;$birthOwned=$p.CreationDate;$now=Get-CimInstance Win32_Process -Filter ('ProcessId='+$idOwned);if($now -and $now.CreationDate -eq $birthOwned -and $now.ExecutablePath.StartsWith($d,[StringComparison]::OrdinalIgnoreCase)){& $env:SystemRoot\\System32\\taskkill.exe /PID $idOwned /T /F|Out-Null}};$remaining=@(Get-CimInstance Win32_Process|Where-Object{$_.ExecutablePath -and $_.ExecutablePath.StartsWith($d,[StringComparison]::OrdinalIgnoreCase)});if($remaining.Count){throw 'owned stage processes remain'};if(Test-Path -LiteralPath $d){Remove-Item -LiteralPath $d -Recurse -Force};if(Test-Path -LiteralPath $d){throw 'cleanup incomplete'}", timeout=40)
            write(out / 'remote-cleanup.json', {'stage': stage, 'complete': True})
        except Exception as cleanup_error:
            write(out / 'remote-cleanup.json', {'stage': stage, 'complete': False,
                  'cleanup_error': str(cleanup_error), 'original_error': str(original_failure)})
            if original_failure is None:
                raise
        finally:
            if created:
                shutil.rmtree(local_stage)


AV_SAMPLES = 6
AV_INTERVAL = 10


def av_settled(previous, current):
    """Defender writes detection (1116) and action (1117) events late; a
    sample is settled when it repeats the previous event set exactly and every
    detection already has its action."""
    if previous is None:
        return False
    key = lambda o: sorted((e.get('id'), e.get('time')) for e in (o.get('events') or []))
    ids = [e.get('id') for e in (current.get('events') or [])]
    return key(previous) == key(current) and ids.count(1116) <= ids.count(1117)


def capture_av(read, samples=AV_SAMPLES, interval=AV_INTERVAL, sleep=time.sleep):
    """Read-only bounded re-reads of the same test process's Defender events.
    Every raw sample is kept by read(i); nothing is re-run or reconfigured."""
    previous = None
    for i in range(samples):
        current = json.loads(read(i))
        if av_settled(previous, current):
            break
        previous = current
        if i + 1 < samples:
            sleep(interval)
    return current


def main():
    global COMMAND_DIR
    signal.signal(signal.SIGTERM, terminate_owned)
    signal.signal(signal.SIGINT, terminate_owned)
    os.umask(0o077)
    plan = json.loads(Path(sys.argv[1]).read_bytes())
    cfg, inp = plan['context'], plan['input']
    root, out = Path(plan['source']), Path(plan['output'])
    COMMAND_DIR = out
    if not root.is_absolute() or not out.is_absolute():
        raise RuntimeError('explicit absolute paths required')
    os.chdir(root)
    profiles = json.loads(Path(cfg['host_profiles']).read_bytes())
    profile = profiles['hosts']['windows-vm']
    if (profiles['schema_version'] != 2 or not profile['batch_mode'] or
            profile['expected_os'] != 'windows' or profile['expected_arch'] != 'amd64' or
            profile['expected_privilege'] != 'elevated'):
        raise RuntimeError('Windows VM profile mismatch')
    host, user = profile['ssh_host'], profile['ssh_user']
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', host) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', user):
        raise RuntimeError('profile SSH identity invalid')
    ps7 = profile['ps7_executable']
    while '\\\\' in ps7:
        ps7 = ps7.replace('\\\\', '\\')
    if not re.fullmatch(r'[A-Za-z]:\\[A-Za-z0-9_\\.:-]+\\pwsh\.exe', ps7) or not re.fullmatch('[0-9a-f]{64}', profile['ps7_sha256']):
        raise RuntimeError('PS7 pinned profile invalid')
    for target, arch, name in [('darwin', 'arm64', 'native-darwin-arm64'), ('windows', 'amd64', 'native-windows-amd64.exe')]:
        env = {**os.environ, 'GOOS': target, 'GOARCH': arch, 'CGO_ENABLED': '0'}
        execute(['go', 'test', '-c', '-trimpath', '-buildvcs=false', '-ldflags=-s -w',
                 '-o', str(out / name), './tests/native'], env=env, timeout=180,
                destination=out / ('build-' + target + '.raw'))
        os.chmod(out / name, 0o700)
    mac_input={**inp, 'native_expected_sha256':hashlib.sha256((out / 'native-darwin-arm64').read_bytes()).hexdigest()}
    write(out / 'macos-input.json', mac_input)
    env = {**os.environ, 'SYT_P08_NATIVE_HOST_RUN': '1',
           'SYT_P08_NATIVE_HOST_INPUT': str(out / 'macos-input.json')}
    raw = execute([str(out / 'native-darwin-arm64'), *ARGS], env=env,
                  destination=out / 'macos.raw')
    events = execute(['go', 'tool', 'test2json', '-t', '-p', PACKAGE], stdin=raw)
    (out / 'macos-events.jsonl').write_bytes(events)
    os.chmod(out / 'macos-events.jsonl', 0o600)

    def ssh(script, **kwargs):
        # Windows OpenSSH's default cmd.exe imposes an8191-character command
        # limit. Stream bounded ASCII orchestration into PS5.1; never embed the
        # growing script in that command line. Receipts seal exact stdin bytes.
        return execute(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
                        user + '@' + host, 'powershell.exe', '-NoLogo', '-NoProfile',
                        '-NonInteractive', '-Command', '-'], stdin=(script+'\n').encode('utf-8'), **kwargs)

    stage_name = 'syt-p08-' + inp['nonce']
    create = ("$ErrorActionPreference='Stop';$d=Join-Path ([IO.Path]::GetTempPath()) " + quote(stage_name) +
              ";if(Test-Path -LiteralPath $d){throw 'stage exists'};[IO.Directory]::CreateDirectory($d)|Out-Null;"
              "$acl=New-Object Security.AccessControl.DirectorySecurity;$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;"
              "$acl.SetOwner($sid);$acl.SetAccessRuleProtection($true,$false);"
              "$rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow');"
              "$acl.AddAccessRule($rule);Set-Acl -LiteralPath $d -AclObject $acl;[Console]::Write($d)")
    stage = ntpath.normpath(ssh(create, timeout=40).decode().strip())
    if not re.fullmatch(r'[A-Za-z]:\\[A-Za-z0-9_. \\-]+', stage) or stage.split('\\')[-1] != stage_name:
        raise RuntimeError('remote private stage invalid')
    with owned_stage(ssh, stage, out) as local_stage:
        (local_stage / 'candidate').mkdir(mode=0o700)
        selected = ['candidate.json', 'windows-amd64.bootstrap.ps1',
                    'windows-amd64.launcher.txt', 'windows-amd64.manifest',
                    'windows-amd64.manifest.sig', 'share-your-terminal-windows-amd64.zip',
                    'share-your-terminal-windows-amd64.exe', 'sbom.json', 'provenance.json']
        for name in selected:
            source = Path(cfg['candidate_directory']) / name
            destination_file = local_stage / 'candidate' / name
            shutil.copyfile(source, destination_file)
            os.chmod(destination_file, 0o600)
            if hashlib.sha256(source.read_bytes()).digest() != hashlib.sha256(destination_file.read_bytes()).digest():
                raise RuntimeError('frozen staging bytes changed')
        shutil.copyfile(out / 'native-windows-amd64.exe', local_stage / 'native.exe')
        shutil.copyfile(cfg['public_policy'], local_stage / 'publisher-policy.json')
        windows_input = {**inp, 'native_expected_sha256':hashlib.sha256((out / 'native-windows-amd64.exe').read_bytes()).hexdigest(), 'candidate_directory': stage + '\\candidate',
                         'public_policy': stage + '\\publisher-policy.json',
                         'machine': 'windows-vmdows', 'proof': stage + '\\proof.json'}
        write(local_stage / 'input.json', windows_input)
        write(out / 'windows-input.json', windows_input)
        destination = user + '@' + host + ':' + stage.replace('\\', '/') + '/'
        upload_assets(local_stage, destination)
        # SCP under an elevated token may give newly copied files the
        # Administrators owner. Observe first, then protect only this fresh
        # nonce-owned staging tree; the product permission check stays strict.
        acl_script = ("$ErrorActionPreference='Stop';$d=" + quote(stage) + ";$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;"
            "$items=@(Get-Item -LiteralPath $d)+@(Get-ChildItem -LiteralPath $d -Recurse -Force);$rows=@();"
            "foreach($item in $items){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'stage reparse rejected'};"
            "$a=Get-Acl -LiteralPath $item.FullName;$owner=([Security.Principal.NTAccount]$a.Owner).Translate([Security.Principal.SecurityIdentifier]);"
            "$own=$owner.Value -eq $sid.Value;$admin=$owner.Value -eq 'S-1-5-32-544';"
            "if(-not $own -and -not $admin){throw 'foreign stage owner'};"
            "$rows+= [ordered]@{name=$item.FullName.Substring($d.Length);owner_is_current=$own;owner_is_administrators=$admin;dacl_protected=$a.AreAccessRulesProtected;"
            "allow_identities=@($a.Access|ForEach-Object{[ordered]@{is_current=($_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $sid.Value);is_system=($_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-18');is_administrators=($_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544');inherited=$_.IsInherited;type=$_.AccessControlType.ToString()}})}};"
            "[IO.File]::WriteAllText((Join-Path $d 'acl-before.json'),(ConvertTo-Json -InputObject $rows -Depth 6 -Compress),(New-Object Text.UTF8Encoding($false)));"
            "foreach($item in $items){if($item.PSIsContainer){$a=New-Object Security.AccessControl.DirectorySecurity;"
            "$rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')}else{"
            "$a=New-Object Security.AccessControl.FileSecurity;$rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')};"
            "$a.SetOwner($sid);$a.SetAccessRuleProtection($true,$false);$a.AddAccessRule($rule);Set-Acl -LiteralPath $item.FullName -AclObject $a};"
            "$verified=@();foreach($item in $items){$a=Get-Acl -LiteralPath $item.FullName;$own=([Security.Principal.NTAccount]$a.Owner).Translate([Security.Principal.SecurityIdentifier]).Value -eq $sid.Value;"
            "if(-not $own -or -not $a.AreAccessRulesProtected){throw 'stage protection failed'};$verified+=[ordered]@{name=$item.FullName.Substring($d.Length);owner_is_current=$own;dacl_protected=$a.AreAccessRulesProtected}};"
            "[IO.File]::WriteAllText((Join-Path $d 'acl-after.json'),(ConvertTo-Json -InputObject $verified -Depth 4 -Compress),(New-Object Text.UTF8Encoding($false)))")
        ssh(acl_script, timeout=45, destination=out / 'windows-stage-protection.raw')
        for name in ['acl-before.json', 'acl-after.json']:
            execute(['scp', '-q', '-o', 'BatchMode=yes', destination + name, str(out / name)], timeout=30)
            os.chmod(out / name, 0o600)
        native_hash = hashlib.sha256((out / 'native-windows-amd64.exe').read_bytes()).hexdigest()
        input_hash=hashlib.sha256((local_stage / 'input.json').read_bytes()).hexdigest()
        guard = ("$ErrorActionPreference='Stop';$d=" + quote(stage) + ";$bin=Join-Path $d 'native.exe';"
                 "$sytMeasuredNativeSHA=(Get-FileHash -LiteralPath $bin -Algorithm SHA256).Hash.ToLowerInvariant();if($sytMeasuredNativeSHA -cne " + quote(native_hash) + "){throw 'harness changed'};"
                 "$sytMeasuredInputSHA=(Get-FileHash -LiteralPath (Join-Path $d 'input.json') -Algorithm SHA256).Hash.ToLowerInvariant();if($sytMeasuredInputSHA -cne " + quote(input_hash) + "){throw 'input changed'};"
                 "$ps7=" + quote(ps7) + ";if((Get-FileHash -LiteralPath $ps7 -Algorithm SHA256).Hash.ToLowerInvariant() -cne " + quote(profile['ps7_sha256']) + "){throw 'PS7 changed'};"
                 "$env:SYT_P05_PS7_EXECUTABLE=$ps7;$env:SYT_P05_PS7_SHA256=" + quote(profile['ps7_sha256']) + ";"
                 "$env:SYT_P08_NATIVE_HOST_RUN='1';$env:SYT_P08_NATIVE_HOST_INPUT=Join-Path $d 'input.json';")
        # Prove byte-preserving launch under a path containing spaces before
        # running any Windows product case. A failure is preserved, not retried.
        spaced = stage + '\\probe path with spaces\\native probe.exe'
        setup = "$d=" + quote(stage) + ";$q=" + quote(spaced) + ";[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($q))|Out-Null;Copy-Item -LiteralPath (Join-Path $d 'native.exe') -Destination $q;"
        probe = ssh(setup + launch_script(stage, spaced, ['-test.list=^TestP08NativeHost$'], 'transport-probe', 30), timeout=45,
                    destination=out / 'windows-transport-probe.raw').decode().strip()
        for name in ['transport-probe.raw', 'transport-probe.stderr', 'transport-probe.process.json']:
            execute(['scp', '-q', '-o', 'BatchMode=yes', destination + name, str(out / name)], timeout=30)
            os.chmod(out / name, 0o600)
        if probe != '0' or (out / 'transport-probe.raw').read_bytes() != b'TestP08NativeHost\n' or (out / 'transport-probe.stderr').stat().st_size != 0:
            raise RuntimeError('path-with-spaces transport probe failed')
        private_probe = ssh(guard + "$env:SYT_P08_NATIVE_PROBE='1';" + launch_script(stage, stage + '\\native.exe',
                            ['-test.v=test2json', '-test.run=^TestP08NativeTransportInput$', '-test.timeout=30s'], 'private-input-probe', 40),
                            timeout=60, destination=out / 'windows-private-input-probe.raw').decode().strip()
        for name in ['private-input-probe.raw', 'private-input-probe.stderr', 'private-input-probe.process.json']:
            execute(['scp', '-q', '-o', 'BatchMode=yes', destination + name, str(out / name)], timeout=30)
            os.chmod(out / name, 0o600)
        if private_probe != '0':
            raise RuntimeError('strict native private-input probe failed')
        script = guard + launch_script(stage, stage + '\\native.exe', ARGS, 'events')
        invocation_error, status = None, None
        try:
            status = ssh(script, timeout=1000, destination=out / 'windows-invocation.raw').decode().strip()
        except Exception as exc:
            invocation_error = exc
        # Always fetch bounded failure output before removing the owned stage.
        for remote, local in [('events.raw', 'windows-vmdows.raw'), ('events.stderr', 'windows-vmdows.stderr'), ('proof.json', 'windows-vmdows-proof.json'), ('events.process.json', 'windows-vmdows-process.json'), ('proof.json.tools.json', 'windows-vmdows-tools.json')]:
            try:
                execute(['scp', '-q', '-C', '-o', 'BatchMode=yes', destination + remote, str(out / local)], timeout=30)
                os.chmod(out / local, 0o600)
            except RuntimeError:
                if status == '0':
                    raise
        av_script=("$ErrorActionPreference='Stop';[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false);$d="+quote(stage)+";$bin=Join-Path $d 'native.exe';$s=Get-MpComputerStatus;"
             "$events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116,1117;StartTime=(Get-Date).AddMinutes(-25)} -MaxEvents 64 -ErrorAction SilentlyContinue|Where-Object{$_.Message.Contains($d)}|ForEach-Object{[ordered]@{id=$_.Id;time=$_.TimeCreated.ToUniversalTime().ToString('o');xml=$_.ToXml()}});"
             "[ordered]@{schema_version=1;machine='windows-vmdows';executable=$bin;captured=[DateTime]::UtcNow.ToString('o');realtime=$s.RealTimeProtectionEnabled;antivirus=$s.AntivirusEnabled;engine=$s.AMEngineVersion;definitions=$s.AntivirusSignatureVersion;events=$events}|ConvertTo-Json -Depth 5 -Compress")
        write(out / 'windows-vmdows-av.json', capture_av(lambda i: ssh(av_script, timeout=40, destination=out / ('windows-av-observation-%d.raw' % i))))
        if invocation_error:
            raise invocation_error
        if status != '0':
            raise RuntimeError('actual Windows VM native failed exit ' + str(status))
        raw = (out / 'windows-vmdows.raw').read_bytes()
        events = execute(['go', 'tool', 'test2json', '-t', '-p', PACKAGE], stdin=raw)
        (out / 'windows-vmdows-events.jsonl').write_bytes(events)
        os.chmod(out / 'windows-vmdows-events.jsonl', 0o600)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(type(exc).__name__ + ': ' + str(exc), file=sys.stderr)
        sys.exit(1)
