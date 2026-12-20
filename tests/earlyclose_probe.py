#!/usr/bin/env python3
"""Measurement probe for early-error response delivery over loopback TCP.

Usage: earlyclose_probe.py [server-binary] [webroot] [iterations] [mode,...]

This is a measurement harness, not a classifier: every scenario sends a fixed
wire image, records the client-observed outcome, and prints outcome counts.
The delayed-fin scenarios model the ordinary scheduling race in which a client
is descheduled after send(2) before it can half-close. Iterations are capped
per server process because hlse-server intentionally rate-limits one source.
"""
import json
import os
import socket
import subprocess
import sys
import time
from collections import Counter

SCAN_BODY = b'{"url":"https://github.com"}'


def make_host():
    return b'Host: 127.0.0.1\r\n'


def wire_for(mode):
    if mode in ('header-over-one-delayed-fin', 'header-over-large-body-delayed-fin'):
        base_mode = mode[:-len('-delayed-fin')]
        wire, _ = wire_for(base_mode)
        return wire, 'delayed'
    if mode == 'header-over-one':
        body = SCAN_BODY
        head = (b'POST /api/v1/scan/url HTTP/1.1\r\n' + make_host() +
                b'Content-Length: ' + str(len(body)).encode() + b'\r\n' +
                b'X-Pad: ')
        baseline = len(head) + len(b'\r\n\r\n')
        pad = 8193 - baseline
        return head + b'a' * pad + b'\r\n\r\n' + body, True
    if mode == 'header-over-large-body':
        body = b'x' * 65536
        head = (b'POST /api/v1/scan/url HTTP/1.1\r\n' + make_host() +
                b'Content-Length: 65536\r\n' +
                b'X-Pad: ')
        baseline = len(head) + len(b'\r\n\r\n')
        pad = 8193 - baseline
        return head + b'a' * pad + b'\r\n\r\n' + body, True
    if mode == 'header-open-over-eof':
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n' + make_host() +
                b'X-Pad: ' + b'a' * 9000), True
    if mode == 'header-open-over-live':
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n' + make_host() +
                b'X-Pad: ' + b'a' * 9000), False
    if mode == 'host-duplicate-body':
        body = SCAN_BODY + b' ' * 8192
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n' +
                b'Host: example.com\r\nHost: example.com\r\n' +
                b'Content-Length: ' + str(len(body)).encode() + b'\r\n' +
                b'\r\n' + body), True
    if mode == 'bad-header-body':
        body = SCAN_BODY + b' ' * 8192
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n' + make_host() +
                b'Broken\r\n' +
                b'Content-Length: ' + str(len(body)).encode() + b'\r\n' +
                b'\r\n' + body), True
    if mode == 'body-too-large':
        body = b'x' * 70000
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n' + make_host() +
                b'Content-Length: 70000\r\n\r\n' + body), True
    if mode == 'trickle-over-cap':
        prefix = (b'POST /api/v1/scan/url HTTP/1.1\r\n' + make_host() +
                  b'X-Pad: ')
        return prefix + b'a' * (8192 - len(prefix)), 'trickle'
    raise SystemExit('unknown mode: ' + mode)


def expected_for(mode):
    if mode.startswith('header-') or mode == 'trickle-over-cap':
        return 431
    if mode == 'body-too-large':
        return 413
    return 400


def complete_response(data):
    if b'\r\n\r\n' not in data:
        return False
    head, body = data.split(b'\r\n\r\n', 1)
    length = None
    for line in head.split(b'\r\n')[1:]:
        if line.lower().startswith(b'content-length:'):
            try:
                length = int(line.split(b':', 1)[1].strip())
            except ValueError:
                pass
    return length is not None and len(body) >= length


def status_for(data):
    try:
        return int(data.split(b' ', 2)[1])
    except (IndexError, ValueError):
        return 0


def one_exchange(port, mode):
    wire, close_write = wire_for(mode)
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.settimeout(3)
    reset = False
    transport_error = None
    shutdown_error = None
    try:
        if close_write == 'trickle':
            s.sendall(wire)
            time.sleep(0.03)
            try:
                s.sendall(b'a' * 4096)
            except (BrokenPipeError, ConnectionResetError) as exc:
                transport_error = type(exc).__name__
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError as exc:
                shutdown_error = f'{type(exc).__name__}:{exc.errno}'
        else:
            s.sendall(wire)
            if close_write:
                if close_write == 'delayed':
                    time.sleep(0.1)
                try:
                    s.shutdown(socket.SHUT_WR)
                except OSError as exc:
                    shutdown_error = f'{type(exc).__name__}:{exc.errno}'
        out = b''
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                return 'timeout', 0, len(out), transport_error
            except (ConnectionResetError, BrokenPipeError) as exc:
                reset = True
                transport_error = transport_error or f'recv:{type(exc).__name__}:{exc.errno}'
                break
            if not chunk:
                break
            out += chunk
    except (ConnectionResetError, BrokenPipeError) as exc:
        return 'send_reset', 0, 0, type(exc).__name__
    finally:
        s.close()
    status = status_for(out)
    complete = complete_response(out)
    if shutdown_error:
        transport_error = (transport_error + ',' if transport_error else '') + 'shutdown:' + shutdown_error
    if complete and status == expected_for(mode) and not reset and not shutdown_error:
        return 'ok', status, len(out), transport_error
    if len(out) == 0 and (reset or shutdown_error):
        return 'reset_no_data', status, len(out), transport_error
    if complete and (reset or shutdown_error):
        return 'complete_but_conn_reset', status, len(out), transport_error
    if len(out) == 0:
        return 'empty_eof', status, len(out), transport_error
    if not complete and (reset or shutdown_error):
        return 'partial_reset', status, len(out), transport_error
    return 'bad_response', status, len(out), transport_error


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


def run_batch(binary, webroot, mode, iterations, port):
    log = open(os.devnull, 'wb')
    proc = subprocess.Popen([binary, '--host', '127.0.0.1', '--port', str(port),
                             '--webroot', webroot], stdout=log, stderr=log)
    try:
        wait_ready(proc, port)
        counts = Counter()
        details = Counter()
        for _ in range(iterations):
            outcome, status, size, transport_error = one_exchange(port, mode)
            counts[outcome] += 1
            details[(outcome, status, size, transport_error or '-')] += 1
        return counts, details
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else './hlse-server'
    webroot = sys.argv[2] if len(sys.argv) > 2 else './web'
    iterations = int(sys.argv[3]) if len(sys.argv) > 3 else 100
    if iterations < 1 or iterations > 250:
        raise SystemExit('iterations must be in the range 1..250 (per-IP rate limit)')
    modes = sys.argv[4].split(',') if len(sys.argv) > 4 else [
        'header-over-one', 'header-open-over-eof', 'header-open-over-live',
        'host-duplicate-body', 'bad-header-body', 'body-too-large',
        'trickle-over-cap'
    ]
    result = {}
    for mode in modes:
        # Batches stay below RATE_LIMIT_MAX (300/min), including readiness probes.
        counts, details = run_batch(binary, webroot, mode, iterations,
                                    unused_port())
        result[mode] = {
            'iterations': iterations,
            'counts': dict(counts),
            'details': [
                {'outcome': k[0], 'status': k[1], 'bytes': k[2],
                 'transport_error': k[3], 'count': v}
                for k, v in sorted(details.items())
            ],
        }
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
