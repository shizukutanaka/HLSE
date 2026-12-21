#!/usr/bin/env python3
"""Measurement probe for close behavior across response-endpoint shapes.

Usage: endpointclose_probe.py [server-binary] [webroot] [iterations] [mode,...]

Modes are endpoint:arrival:extra[:param[:close[:reader]]]. This is a
measurement harness, not a classifier: each scenario sends a fixed wire image,
records the client-observed response frames and transport ending, and prints
outcome counts. The harness copies the supplied webroot into a temporary
fixture and replaces index.html with a deterministic 1 MiB asset so the large
static routes have the same size on every run.
"""
import hashlib
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter

LARGE_ASSET_SIZE = 1024 * 1024
PIPELINED = (b'GET /api/v1/health HTTP/1.1\r\n'
             b'Host: 127.0.0.1\r\nConnection: close\r\n\r\n')

POST_BODIES = {
    'post-scan-url': b'{"url":"https://github.com"}',
    'post-scan-text': b'{"text":"ordinary informational text"}',
    'post-scan-secrets': b'{"text":"ordinary informational text"}',
    'post-scan-file': b'{"filename":"plain.txt","content":"ordinary text"}',
    'post-scan-badjson': b'{"nope":1}',
    'post-404': b'{"url":"https://github.com"}',
}

ENDPOINTS = {
    'get-health': ('GET', '/api/v1/health'),
    'head-health': ('HEAD', '/api/v1/health'),
    'get-version': ('GET', '/api/v1/version'),
    'get-static-small': ('GET', '/style.css'),
    'head-static-small': ('HEAD', '/style.css'),
    'get-static-large': ('GET', '/index.html'),
    'head-static-large': ('HEAD', '/index.html'),
    'get-404': ('GET', '/api/v1/bogus'),
    'head-404': ('HEAD', '/api/v1/bogus'),
    'put-405': ('PUT', '/api/v1/health'),
    'post-scan-url': ('POST', '/api/v1/scan/url'),
    'post-scan-text': ('POST', '/api/v1/scan/text'),
    'post-scan-secrets': ('POST', '/api/v1/scan/secrets'),
    'post-scan-file': ('POST', '/api/v1/scan/file'),
    'post-scan-badjson': ('POST', '/api/v1/scan/url'),
    'post-404': ('POST', '/api/v1/no-such-endpoint'),
}


def request_for(endpoint):
    method, path = ENDPOINTS[endpoint]
    body = POST_BODIES.get(endpoint, b'')
    head = (method.encode('ascii') + b' ' + path.encode('ascii') + b' HTTP/1.1\r\n'
            b'Host: 127.0.0.1\r\n')
    if body:
        head += b'Content-Length: ' + str(len(body)).encode('ascii') + b'\r\n'
    head += b'Connection: close\r\n\r\n'
    return head, body


def trailing_for(kind):
    if kind == 'none':
        return b''
    if kind == 'garbage1':
        return b'X'
    if kind == 'garbage64':
        return b'X' * 64
    if kind == 'pipelined':
        return PIPELINED
    raise ValueError(kind)


def parse_mode(mode):
    # endpoint:arrival:extra[:param[:close[:reader]]] where close is "fin" or
    # "open" and reader is "immediate" or "slow".
    parts = mode.split(':')
    while len(parts) < 6:
        parts.append('')
    return parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]


def parse_response(data, headless):
    """Return transport-independent facts about the first response frame."""
    result = {
        'status': 0,
        'responses': 0,
        'content_length': -1,
        'body_len': 0,
        'body_sha256': '-',
        'complete': False,
    }
    marker = b'HTTP/1.1 '
    result['responses'] = data.count(marker)
    if not data.startswith(marker) or b'\r\n\r\n' not in data:
        result['body_len'] = max(0, len(data))
        return result

    head, body = data.split(b'\r\n\r\n', 1)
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


def recv_all(sock, out, events, reader):
    reset = False
    timeout = False

    def note(name, exc=None):
        events.append(name if exc is None else f'{name}:{type(exc).__name__}:{getattr(exc, "errno", "-")}')

    while True:
        try:
            chunk = sock.recv(1024 if reader == 'slow' else 65536)
        except socket.timeout:
            note('recv-timeout')
            timeout = True
            break
        except OSError as exc:
            reset = True
            note('recv', exc)
            break
        if not chunk:
            note('eof')
            break
        out += chunk
        if reader == 'slow':
            time.sleep(0.001)
    return out, reset, timeout


def one(port, mode):
    endpoint, arrival, extra_kind, param, close_mode, reader = parse_mode(mode)
    if endpoint not in ENDPOINTS:
        raise ValueError(endpoint)
    if not reader:
        reader = 'immediate'
    head, framed = request_for(endpoint)
    extra = trailing_for(extra_kind)
    if extra_kind == 'pipelined':
        # Measure pipelining before the first request has opted out of
        # persistence; the server's response still carries Connection: close.
        close_header = b'Connection: close\r\n'
        if close_header not in head:
            raise ValueError('pipelined fixture lacks connection header')
        head = head.replace(close_header, b'', 1)
    exact = head + framed
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.settimeout(2.0)
    events = []
    out = b''
    reset = False
    timeout = False

    def note(name, exc=None):
        events.append(name if exc is None else f'{name}:{type(exc).__name__}:{getattr(exc, "errno", "-")}')

    def sendall(label, data):
        if not data:
            return True
        try:
            s.sendall(data)
            note(label)
            return True
        except OSError as exc:
            note(label, exc)
            return False

    try:
        if arrival == 'coalesced':
            sendall('send-all', exact + extra)
        elif arrival == 'split-fast':
            sendall('send-exact', exact)
            sendall('send-extra', extra)
        elif arrival == 'split-delay':
            sendall('send-exact', exact)
            time.sleep(float(param or '0.005'))
            sendall('send-extra', extra)
        elif arrival == 'split-head':
            sendall('send-head', head)
            time.sleep(float(param or '0.05'))
            sendall('send-body-extra', framed + extra)
        elif arrival == 'after-poll':
            sendall('send-exact', exact)
            try:
                readable, _, _ = select.select([s], [], [], 1.0)
                note('poll-readable' if readable else 'poll-timeout')
            except OSError as exc:
                note('poll', exc)
            if param:
                time.sleep(float(param))
            sendall('send-extra', extra)
        elif arrival == 'after-recv':
            sendall('send-exact', exact)
            try:
                headless = endpoint.startswith('head-')
                while True:
                    info = parse_response(out, headless)
                    if info['complete']:
                        break
                    chunk = s.recv(1024 if reader == 'slow' else 65536)
                    if not chunk:
                        break
                    out += chunk
                    if reader == 'slow':
                        time.sleep(0.001)
                note('recv-control')
            except OSError as exc:
                note('recv-control', exc)
            if param:
                time.sleep(float(param))
            sendall('send-extra', extra)
        else:
            raise ValueError(arrival)

        if not close_mode:
            close_mode = 'fin' if arrival in ('coalesced', 'split-fast', 'split-head') else 'open'
        if close_mode == 'fin':
            try:
                s.shutdown(socket.SHUT_WR)
                note('fin')
            except OSError as exc:
                note('fin', exc)

        more, got_reset, got_timeout = recv_all(s, out, events, reader)
        out = more
        reset = reset or got_reset
        timeout = timeout or got_timeout
    finally:
        s.close()

    info = parse_response(out, endpoint.startswith('head-'))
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
        outcome = 'partial-timeout' if len(out) else 'empty-timeout'
    else:
        outcome = 'partial-no-reset'
    return {
        'outcome': outcome,
        'status': info['status'],
        'responses': info['responses'],
        'complete': complete,
        'content_length': info['content_length'],
        'body_len': info['body_len'],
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


def run_batch(binary, webroot, mode, iterations):
    port = unused_port()
    log = open(os.devnull, 'wb')
    proc = subprocess.Popen([binary, '--host', '127.0.0.1', '--port', str(port),
                             '--webroot', webroot], stdout=log, stderr=log)
    try:
        wait_ready(proc, port)
        counts = Counter()
        examples = {}
        for _ in range(iterations):
            r = one(port, mode)
            key = (r['outcome'], r['status'], r['responses'], r['complete'],
                   r['content_length'], r['body_len'], r['body_sha256'], r['bytes'])
            counts[key] += 1
            examples.setdefault(key, r['events'])
        return [
            {'outcome': k[0], 'status': k[1], 'responses': k[2], 'complete': k[3],
             'content_length': k[4], 'body_len': k[5], 'body_sha256': k[6],
             'bytes': k[7], 'count': v, 'events': examples[k]}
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


def large_fixture(base):
    tmp = tempfile.TemporaryDirectory(prefix='hlse-endpoint-webroot-')
    root = os.path.join(tmp.name, 'web')
    shutil.copytree(base, root)
    pattern = (b'<!-- deterministic large static fixture for close measurement -->\n'
               b'<p>abcdefghijklmnopqrstuvwxyz0123456789</p>\n')
    repeats = (LARGE_ASSET_SIZE // len(pattern)) + 1
    large = (pattern * repeats)[:LARGE_ASSET_SIZE]
    with open(os.path.join(root, 'index.html'), 'wb') as f:
        f.write(large)
    return tmp, root


def default_modes():
    endpoints = sorted(ENDPOINTS)
    shapes = [
        'coalesced:none:none',
        'coalesced:garbage1',
        'split-fast:garbage1::fin',
        'split-fast:garbage1::open',
        'split-delay:garbage1:0.001:open',
        'split-delay:garbage1:0.010:open',
        'after-poll:garbage1::open',
        'coalesced:pipelined',
        'split-fast:pipelined::fin',
        'split-fast:pipelined::open',
        'split-delay:pipelined:0.010:open',
        'after-poll:pipelined::open',
        'split-fast:garbage64::open',
        'split-head:garbage1:0.050:open',
        'split-head:pipelined:0.050:open',
        'after-recv:garbage1::open',
    ]
    return [endpoint + ':' + shape for endpoint in endpoints for shape in shapes]


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else './hlse-server'
    webroot = sys.argv[2] if len(sys.argv) > 2 else './web'
    iterations = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    if iterations < 1 or iterations > 250:
        raise SystemExit('iterations must be in the range 1..250')
    modes = sys.argv[4].split(',') if len(sys.argv) > 4 else default_modes()
    fixture, fixed_webroot = large_fixture(webroot)
    try:
        result = {}
        for mode in modes:
            result[mode] = run_batch(binary, fixed_webroot, mode, iterations)
        print(json.dumps(result, indent=2, sort_keys=True))
    finally:
        fixture.cleanup()


if __name__ == '__main__':
    main()
