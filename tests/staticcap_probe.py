#!/usr/bin/env python3
"""Measurement probe for static-asset size boundaries and failure close behavior.

Usage: staticcap_probe.py [server-binary] [webroot] [iterations] [mode,...]

Modes are size:state:method[:trailing[:close]]. The harness copies the supplied
webroot into a temporary fixture, replaces index.html with externally controlled
file states, sends one fixed wire image per connection, and records the complete
client-observed response frame plus the transport ending. It is a measurement
harness, not a classifier: rows are printed as counts and facts, never reduced
to a pass/fail guess from the server's own output.
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter

CAP = 4 * 1024 * 1024
SIZES = {
    'empty': 0,
    'small': 1,
    'below-cap': CAP - 1,
    'cap': CAP,
    'over-cap': CAP + 1,
}
STATES = ('normal', 'absent', 'unreadable', 'directory')
PIPELINED = (b'GET /api/v1/health HTTP/1.1\r\n'
             b'Host: 127.0.0.1\r\nConnection: close\r\n\r\n')


def trailing_for(kind):
    if kind in ('', 'none'):
        return b''
    if kind == 'garbage1':
        return b'X'
    if kind == 'garbage64':
        return b'X' * 64
    if kind == 'pipelined':
        return PIPELINED
    raise ValueError(kind)


def parse_mode(mode):
    parts = mode.split(':')
    while len(parts) < 5:
        parts.append('')
    size_name, state, method = parts[0], parts[1], parts[2].lower()
    trailing = parts[3] or 'none'
    close_mode = parts[4] or 'fin'
    if size_name not in SIZES:
        raise ValueError(size_name)
    if state not in STATES:
        raise ValueError(state)
    if method not in ('get', 'head'):
        raise ValueError(method)
    if close_mode not in ('fin', 'open'):
        raise ValueError(close_mode)
    return size_name, state, method, trailing, close_mode


def write_deterministic(path, size):
    pattern = (b'<!-- deterministic static boundary fixture -->\n'
               b'<p>abcdefghijklmnopqrstuvwxyz0123456789</p>\n')
    with open(path, 'wb') as f:
        left = size
        while left:
            chunk = pattern[:left] if left < len(pattern) else pattern
            f.write(chunk)
            left -= len(chunk)


def clear_index(path):
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def materialize(root, size, state):
    path = os.path.join(root, 'index.html')
    clear_index(path)
    precondition = 'ok'
    if state in ('normal', 'unreadable'):
        write_deterministic(path, size)
        if state == 'unreadable':
            os.chmod(path, 0)
            try:
                with open(path, 'rb'):
                    pass
                precondition = 'invalid:unreadable-file-opened'
            except PermissionError:
                pass
            except OSError as exc:
                precondition = 'invalid:unreadable-check-' + type(exc).__name__
        elif os.path.getsize(path) != size:
            precondition = 'invalid:fixture-size'
    elif state == 'directory':
        os.mkdir(path)
        if not os.path.isdir(path):
            precondition = 'invalid:directory-fixture'
    elif os.path.lexists(path):
        precondition = 'invalid:absent-fixture'
    return precondition


def parse_response(data, headless):
    result = {
        'status': 0,
        'responses': data.count(b'HTTP/1.1 '),
        'content_length': -1,
        'body_len': 0,
        'wire_body_len': 0,
        'body_sha256': '-',
        'complete': False,
    }
    if not data.startswith(b'HTTP/1.1 ') or b'\r\n\r\n' not in data:
        result['body_len'] = len(data)
        result['wire_body_len'] = len(data)
        return result
    head, body = data.split(b'\r\n\r\n', 1)
    result['wire_body_len'] = len(body)
    try:
        result['status'] = int(head.split(b' ', 2)[1])
    except (IndexError, ValueError):
        pass
    length = None
    for line in head.split(b'\r\n')[1:]:
        if line.lower().startswith(b'content-length:'):
            try:
                length = int(line.split(b':', 1)[1].strip())
            except ValueError:
                pass
    if length is None:
        return result
    result['content_length'] = length
    expected = 0 if headless else length
    result['body_len'] = min(len(body), expected) if expected else 0
    visible_body = body[:expected] if expected else b''
    result['body_sha256'] = hashlib.sha256(visible_body).hexdigest()[:16]
    result['complete'] = len(body) >= expected
    return result


def one(port, mode):
    size_name, state, method, trailing_kind, close_mode = parse_mode(mode)
    del state  # state is fixture state; the request wire itself is fixed here
    trailing = trailing_for(trailing_kind)
    request = (method.upper().encode('ascii') + b' /index.html HTTP/1.1\r\n'
               b'Host: 127.0.0.1\r\nConnection: close\r\n\r\n')
    if trailing_kind == 'pipelined':
        request = request.replace(b'Connection: close\r\n', b'', 1)
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.settimeout(2.0)
    events = []
    out = b''
    reset = False
    timeout = False

    def note(name, exc=None):
        events.append(name if exc is None else f'{name}:{type(exc).__name__}:{getattr(exc, "errno", "-")}')

    try:
        try:
            s.sendall(request + trailing)
            note('send-all')
        except OSError as exc:
            note('send-all', exc)
        if close_mode == 'fin':
            try:
                s.shutdown(socket.SHUT_WR)
                note('fin')
            except OSError as exc:
                note('fin', exc)
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                note('recv-timeout')
                timeout = True
                break
            except OSError as exc:
                note('recv', exc)
                reset = True
                break
            if not chunk:
                note('eof')
                break
            out += chunk
    finally:
        s.close()

    info = parse_response(out, method == 'head')
    complete = info['complete']
    if complete and not reset:
        outcome = 'ok-complete'
    elif complete and reset:
        outcome = 'complete-then-reset'
    elif len(out) == 0 and reset:
        outcome = 'reset-no-data'
    elif len(out) == 0:
        outcome = 'empty-no-reset'
    elif reset:
        outcome = 'partial-then-reset'
    elif timeout:
        outcome = 'partial-timeout'
    else:
        outcome = 'partial-no-reset'
    return {
        'outcome': outcome,
        'status': info['status'],
        'responses': info['responses'],
        'complete': complete,
        'content_length': info['content_length'],
        'body_len': info['body_len'],
        'wire_body_len': info['wire_body_len'],
        'body_sha256': info['body_sha256'],
        'bytes': len(out),
        'events': ','.join(events),
    }


def unused_port():
    s = socket.socket()
    try:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]
    finally:
        s.close()


def wait_ready(proc, port):
    deadline = time.time() + 3
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError('server exited during startup')
        try:
            c = socket.create_connection(('127.0.0.1', port), timeout=0.2)
            c.close()
            return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError('server did not become ready')


def fixture_copy(base):
    tmp = tempfile.TemporaryDirectory(prefix='hlse-staticcap-webroot-')
    root = os.path.join(tmp.name, 'web')
    shutil.copytree(base, root)
    return tmp, root


def run_batch(binary, webroot, mode, iterations):
    size_name, state, _, _, _ = parse_mode(mode)
    size = SIZES[size_name]
    precondition = materialize(webroot, size, state)
    port = unused_port()
    log = open(os.devnull, 'wb')
    proc = subprocess.Popen([binary, '--host', '127.0.0.1', '--port', str(port),
                             '--webroot', webroot], stdout=log, stderr=log)
    try:
        wait_ready(proc, port)
        if precondition != 'ok':
            return [{'outcome': 'precondition-invalid', 'detail': precondition,
                     'count': iterations}]
        counts = Counter()
        examples = {}
        for _ in range(iterations):
            r = one(port, mode)
            key = (r['outcome'], r['status'], r['responses'], r['complete'],
                   r['content_length'], r['body_len'], r['wire_body_len'],
                   r['body_sha256'], r['bytes'])
            counts[key] += 1
            examples.setdefault(key, r['events'])
        return [
            {'outcome': k[0], 'status': k[1], 'responses': k[2], 'complete': k[3],
             'content_length': k[4], 'body_len': k[5], 'wire_body_len': k[6],
             'body_sha256': k[7], 'bytes': k[8], 'count': v, 'events': examples[k]}
            for k, v in sorted(counts.items())
        ]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


def default_modes():
    modes = []
    for size_name in SIZES:
        for state in STATES:
            for method in ('get', 'head'):
                modes.append(f'{size_name}:{state}:{method}:none:fin')
    for state in STATES:
        for trailing in ('garbage1', 'pipelined'):
            for close_mode in ('fin', 'open'):
                modes.append(f'small:{state}:get:{trailing}:{close_mode}')
    return modes


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else './hlse-server'
    webroot = sys.argv[2] if len(sys.argv) > 2 else './web'
    iterations = int(sys.argv[3]) if len(sys.argv) > 3 else 3
    if iterations < 1 or iterations > 50:
        raise SystemExit('iterations must be in the range 1..50')
    modes = sys.argv[4].split(',') if len(sys.argv) > 4 else default_modes()
    fixture, fixed_webroot = fixture_copy(webroot)
    try:
        result = {}
        for mode in modes:
            result[mode] = run_batch(binary, fixed_webroot, mode, iterations)
        print(json.dumps(result, indent=2, sort_keys=True))
    finally:
        fixture.cleanup()


if __name__ == '__main__':
    main()
