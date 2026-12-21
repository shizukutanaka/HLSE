#!/usr/bin/env python3
"""Measurement probe for bytes following one complete request on a connection.

Usage: afterchunk_probe.py [server-binary] [webroot] [iterations] [mode,...]

Modes are framing:arrival:extra[:param[:close]]. This is a measurement
harness, not a classifier: each scenario sends a fixed wire image, records the
client-observed outcome, and prints outcome counts. The te-aligned fixtures
place the terminal chunked blank line exactly at the decoder's 1024-byte
staging-read boundary so already-delivered trailing bytes remain outside the
message when decoding completes.
"""
import json
import os
import select
import socket
import subprocess
import sys
import time
from collections import Counter

SCAN_BODY = b'{"url":"https://github.com"}'
PIPELINED = (b'GET /api/v1/health HTTP/1.1\r\n'
             b'Host: 127.0.0.1\r\nConnection: close\r\n\r\n')


def head_for(framing):
    if framing == 'get':
        return (b'GET /api/v1/health HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\nConnection: close\r\n\r\n'), b''
    if framing == 'cl':
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Content-Length: ' + str(len(SCAN_BODY)).encode() + b'\r\n'
                b'Connection: close\r\n\r\n'), SCAN_BODY
    if framing == 'te':
        enc = hex(len(SCAN_BODY))[2:].encode() + b'\r\n' + SCAN_BODY + b'\r\n0\r\n\r\n'
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Transfer-Encoding: chunked\r\n'
                b'Connection: close\r\n\r\n'), enc
    if framing == 'te-trailer':
        enc = hex(len(SCAN_BODY))[2:].encode() + b'\r\n' + SCAN_BODY + b'\r\n0\r\nX-T: v\r\n\r\n'
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Transfer-Encoding: chunked\r\n'
                b'Connection: close\r\n\r\n'), enc
    if framing in ('te-aligned', 'te-trailer-aligned'):
        # Pad a valid chunk extension so the terminal blank line ends exactly
        # at the decoder's 1024-byte staging-read boundary. Any byte after it
        # is therefore already on the wire but outside the bytes the decoder
        # consumed when the message completed.
        terminal = (b'0\r\n\r\n' if framing == 'te-aligned'
                    else b'0\r\nX-T: v\r\n\r\n')
        size_hex = hex(len(SCAN_BODY))[2:].encode()
        fixed = len(size_hex) + 2 + len(SCAN_BODY) + 2 + len(terminal)
        ext_len = 1024 - fixed
        filler_len = ext_len - len(b';x=')
        if filler_len < 0:
            raise ValueError('alignment fixture impossible')
        enc = (size_hex + b';x=' + b'a' * filler_len + b'\r\n' +
               SCAN_BODY + b'\r\n' + terminal)
        if len(enc) != 1024:
            raise AssertionError(len(enc))
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Transfer-Encoding: chunked\r\n'
                b'Connection: close\r\n\r\n'), enc
    raise ValueError(framing)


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
    # framing:arrival:extra[:param[:close]] where close is "fin" or "open".
    parts = mode.split(':')
    while len(parts) < 5:
        parts.append('')
    return parts[0], parts[1], parts[2], parts[3], parts[4]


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


def response_summary(data):
    count = data.count(b'HTTP/1.1 ')
    try:
        status = int(data.split(b' ', 2)[1])
    except (IndexError, ValueError):
        status = 0
    markers = []
    if b'"action":"SAFE"' in data:
        markers.append('scan-safe')
    if b'"status":"ok"' in data:
        markers.append('health-ok')
    if b'"error"' in data:
        markers.append('error')
    return status, count, '+'.join(markers) or '-', complete_response(data)


def one(port, mode):
    framing, arrival, extra_kind, param, close_mode = parse_mode(mode)
    head, framed = head_for(framing)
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
    s.settimeout(1.0)
    events = []
    out = b''
    reset = False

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
            # Wait for response bytes to become visible, but deliberately do not
            # consume them. Then inject trailing bytes into the close race.
            try:
                readable, _, _ = select.select([s], [], [], 1.0)
                note('poll-readable' if readable else 'poll-timeout')
            except OSError as exc:
                note('poll', exc)
            sendall('send-extra', extra)
        elif arrival == 'after-recv':
            sendall('send-exact', exact)
            # Consume the response first, then send extra. This is a negative
            # control for bytes strictly after the response has been received.
            try:
                while b'\r\n\r\n' not in out or not complete_response(out):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    out += chunk
                note('recv-control')
            except OSError as exc:
                note('recv-control', exc)
            sendall('send-extra', extra)
        else:
            raise ValueError(arrival)

        if not close_mode:
            close_mode = 'fin' if arrival in ('coalesced', 'split-fast') else 'open'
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
                break
            except OSError as exc:
                reset = True
                note('recv', exc)
                break
            if not chunk:
                note('eof')
                break
            out += chunk
    finally:
        s.close()

    status, responses, markers, complete = response_summary(out)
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
    else:
        outcome = 'partial-no-reset'
    return {
        'outcome': outcome,
        'status': status,
        'responses': responses,
        'markers': markers,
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
            key = (r['outcome'], r['status'], r['responses'], r['markers'], r['bytes'])
            counts[key] += 1
            examples.setdefault(key, r['events'])
        return [
            {'outcome': k[0], 'status': k[1], 'responses': k[2], 'markers': k[3],
             'bytes': k[4], 'count': v, 'events': examples[k]}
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


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else './hlse-server'
    webroot = sys.argv[2] if len(sys.argv) > 2 else './web'
    iterations = int(sys.argv[3]) if len(sys.argv) > 3 else 30
    if iterations < 1 or iterations > 250:
        raise SystemExit('iterations must be in the range 1..250')
    if len(sys.argv) > 4:
        modes = sys.argv[4].split(',')
    else:
        modes = []
        for framing in ('get', 'cl', 'te', 'te-trailer'):
            modes.append(framing + ':coalesced:none:none')
            for extra in ('garbage1', 'garbage64', 'pipelined'):
                modes.append(framing + ':coalesced:' + extra)
                modes.append(framing + ':split-fast:' + extra + '::fin')
                modes.append(framing + ':split-fast:' + extra + '::open')
                modes.append(framing + ':split-delay:' + extra + ':0.001:open')
                modes.append(framing + ':split-delay:' + extra + ':0.010:open')
                modes.append(framing + ':after-poll:' + extra + '::open')
        modes += ['cl:after-recv:garbage1', 'te:after-recv:garbage1']
    result = {}
    for mode in modes:
        result[mode] = run_batch(binary, webroot, mode, iterations)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
