#!/usr/bin/env python3
"""Measurement probe for accept-loop rejection delivery over loopback TCP.

Usage: acceptloop_probe.py [server-binary] [webroot] [iterations] [mode,...]

The accept loop answers 429/503 without reading the request. This harness
first creates the externally controlled precondition (an exhausted per-IP rate
window, or MAX_CONCURRENT occupied connections), then sends fixed wire images
and records what the client observes. It also measures how quickly a second
rejected connection is answered while the first rejected connection keeps its
write side open: that is the acceptance-latency cost of any close-time drain.
This is a measurement harness, not a classifier; expected statuses are fixed
by scenario and the counts are printed rather than reduced to a pass/fail guess.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections import Counter

BODY_SIZE = 65536
REJECTION_DELAY_S = 0.1
ACCEPT_TRIGGER_SETTLE_S = 0.03


def large_wire():
    body = b'x' * BODY_SIZE
    return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
            b'Host: 127.0.0.1\r\n'
            b'Content-Length: ' + str(BODY_SIZE).encode('ascii') + b'\r\n'
            b'\r\n' + body)


WIRE = large_wire()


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


def recv_response(s):
    out = b''
    reset = False
    transport_error = None
    while True:
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            return out, reset, (transport_error or 'recv:timeout'), True
        except (ConnectionResetError, BrokenPipeError) as exc:
            reset = True
            transport_error = transport_error or f'recv:{type(exc).__name__}:{exc.errno}'
            break
        if not chunk:
            break
        out += chunk
    return out, reset, transport_error, False


def classify(data, expected_status, reset, transport_error, timed_out):
    status = status_for(data)
    complete = complete_response(data)
    if complete and status == expected_status and not reset and not transport_error:
        return 'ok', status, len(data), transport_error
    if len(data) == 0 and (reset or transport_error):
        return 'reset_no_data', status, len(data), transport_error
    if complete and (reset or transport_error):
        return 'complete_but_conn_reset', status, len(data), transport_error
    if len(data) == 0:
        return 'empty_eof', status, len(data), transport_error
    if not complete and (reset or transport_error):
        return 'partial_reset', status, len(data), transport_error
    if timed_out:
        return 'timeout', status, len(data), transport_error
    return 'bad_response', status, len(data), transport_error


def one_rejection_exchange(port, expected_status):
    """Send one maximum-size request, then half-close only after a delay.

    The delay is the ordinary scheduling race from the wave-284 probe: the
    server has time to write and close before the client's half-close. Keeping
    the wire large also makes the server-side close race visible if nobody
    reads the input, without depending on parser behavior (the accept-loop
    paths never parse it).
    """
    s = socket.create_connection(('127.0.0.1', port), timeout=3)
    s.settimeout(3)
    transport_error = None
    shutdown_error = None
    try:
        try:
            s.sendall(WIRE)
        except (BrokenPipeError, ConnectionResetError) as exc:
            return 'send_reset', 0, 0, f'send:{type(exc).__name__}:{exc.errno}'
        time.sleep(REJECTION_DELAY_S)
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError as exc:
            shutdown_error = f'shutdown:{type(exc).__name__}:{exc.errno}'
        out, reset, recv_error, timed_out = recv_response(s)
    finally:
        s.close()
    if shutdown_error:
        transport_error = (recv_error + ',' if recv_error else '') + shutdown_error
    else:
        transport_error = recv_error
    return classify(out, expected_status, reset, transport_error, timed_out)


def one_accept_latency_sample(port, expected_status):
    """Measure a second rejection while the first rejected writer stays open.

    The trigger connection sends one unread byte and keeps writing open. After
    30 ms the server has had ample time to enter any close-time cleanup. The
    sentinel connection then measures post-connect-to-complete-rejection
    latency: a drain in the accept loop would show up here directly, while handoff to
    non-accepting cleanup should not.
    """
    trigger = socket.create_connection(('127.0.0.1', port), timeout=3)
    trigger.settimeout(3)
    sentinel = None
    started = time.monotonic()
    elapsed_ms = None
    outcome = 'sentinel_error'
    status = 0
    size = 0
    transport_error = None
    try:
        try:
            trigger.sendall(b'x')
        except (BrokenPipeError, ConnectionResetError):
            pass
        time.sleep(ACCEPT_TRIGGER_SETTLE_S)

        sentinel = socket.create_connection(('127.0.0.1', port), timeout=3)
        sentinel.settimeout(3)
        started = time.monotonic()
        try:
            sentinel.sendall(b'y')
        except (BrokenPipeError, ConnectionResetError) as exc:
            transport_error = f'send:{type(exc).__name__}:{exc.errno}'
        out, reset, recv_error, timed_out = recv_response(sentinel)
        elapsed_ms = (time.monotonic() - started) * 1000.0
        if recv_error:
            transport_error = (transport_error + ',' if transport_error else '') + recv_error
        outcome, status, size, transport_error = classify(
            out, expected_status, reset, transport_error, timed_out)
    except OSError as exc:
        transport_error = f'connect:{type(exc).__name__}:{exc.errno}'
        elapsed_ms = (time.monotonic() - started) * 1000.0
    finally:
        if sentinel is not None:
            sentinel.close()
        trigger.close()
    return outcome, elapsed_ms, status, size, transport_error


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


def start_server(binary, webroot, port):
    log = open(os.devnull, 'wb')
    proc = subprocess.Popen([binary, '--host', '127.0.0.1', '--port', str(port),
                             '--webroot', webroot], stdout=log, stderr=log)
    wait_ready(proc, port)
    return proc, log


def stop_server(proc, log):
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    log.close()

def consume_rate_window(port):
    """Finish the 300-connection fixed window from this single loopback source.

    wait_ready consumed connection number one. The probe connection is queued
    behind these complete health requests, so FIFO accept ordering makes the
    next probe connection the 301st.
    """
    health = (b'GET /api/v1/health HTTP/1.1\r\n'
              b'Host: 127.0.0.1\r\n'
              b'Connection: close\r\n\r\n')
    for _ in range(299):
        s = socket.create_connection(('127.0.0.1', port), timeout=2)
        s.settimeout(2)
        s.sendall(health)
        while s.recv(65536):
            pass
        s.close()


def filler_wire():
    return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
            b'Host: 127.0.0.1\r\n'
            b'X-Fill: ')


def drip_fillers(sockets, stop):
    while not stop.is_set():
        time.sleep(0.25)
        if stop.is_set():
            break
        for s in sockets:
            try:
                s.send(b'a')
            except OSError:
                pass


def open_capacity_fillers(port):
    """Open 64 request sockets that remain inside read_request.

    This count is fixed by the server's documented MAX_CONCURRENT value. The
    sockets hold incomplete header blocks open and are periodically dribbled
    one byte so the server's ten-second receive timeout cannot expire during
    the measurement batch.
    """
    sockets = []
    for _ in range(64):
        s = socket.create_connection(('127.0.0.1', port), timeout=2)
        s.sendall(filler_wire())
        sockets.append(s)
    stop = threading.Event()
    thread = threading.Thread(target=drip_fillers, args=(sockets, stop), daemon=True)
    thread.start()
    # Give the accept loop a short, fixed interval to accept the burst and
    # increment its counter before the capacity probe begins.
    time.sleep(0.25)
    return sockets, stop, thread


def close_capacity_fillers(sockets, stop, thread):
    stop.set()
    thread.join(timeout=1)
    for s in sockets:
        try:
            s.close()
        except OSError:
            pass


def summarize_latency(samples):
    if not samples:
        return {'count': 0}
    ordered = sorted(samples)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        median = ordered[mid]
    else:
        median = (ordered[mid - 1] + ordered[mid]) / 2.0
    p95_index = min(len(ordered) - 1, int(len(ordered) * 0.95 + 0.999999))
    return {
        'count': len(ordered),
        'min': round(ordered[0], 3),
        'median': round(median, 3),
        'p95': round(ordered[p95_index], 3),
        'max': round(ordered[-1], 3),
    }


def run_batch(binary, webroot, mode, iterations):
    expected_status = 429 if mode == 'rate-429' else 503
    port = unused_port()
    proc, log = start_server(binary, webroot, port)
    fillers = []
    filler_stop = None
    filler_thread = None
    try:
        if mode == 'rate-429':
            consume_rate_window(port)
        else:
            fillers, filler_stop, filler_thread = open_capacity_fillers(port)

        rejection_counts = Counter()
        rejection_details = Counter()
        accept_outcomes = Counter()
        accept_details = Counter()
        accept_samples = []

        for _ in range(iterations):
            outcome, status, size, transport_error = one_rejection_exchange(
                port, expected_status)
            rejection_counts[outcome] += 1
            rejection_details[(outcome, status, size, transport_error or '-')] += 1

            outcome, elapsed_ms, status, size, transport_error = \
                one_accept_latency_sample(port, expected_status)
            accept_outcomes[outcome] += 1
            if elapsed_ms is not None:
                accept_samples.append(elapsed_ms)
            accept_details[(outcome, status, size, transport_error or '-')] += 1

        return {
            'iterations': iterations,
            'rejection_counts': dict(rejection_counts),
            'rejection_details': [
                {'outcome': k[0], 'status': k[1], 'bytes': k[2],
                 'transport_error': k[3], 'count': v}
                for k, v in sorted(rejection_details.items())
            ],
            'accept_latency_ms': summarize_latency(accept_samples),
            'accept_outcomes': dict(accept_outcomes),
            'accept_details': [
                {'outcome': k[0], 'status': k[1], 'bytes': k[2],
                 'transport_error': k[3], 'count': v}
                for k, v in sorted(accept_details.items())
            ],
        }
    finally:
        if fillers:
            close_capacity_fillers(fillers, filler_stop, filler_thread)
        stop_server(proc, log)


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else './hlse-server'
    webroot = sys.argv[2] if len(sys.argv) > 2 else './web'
    iterations = int(sys.argv[3]) if len(sys.argv) > 3 else 50
    # A capacity batch uses three probe connections per iteration in
    # addition to readiness and the 64 fillers. Keeping the cap at 70 leaves
    # the whole batch inside the server's fixed 300-connection rate window.
    if iterations < 1 or iterations > 70:
        raise SystemExit('iterations must be in the range 1..70')
    modes = sys.argv[4].split(',') if len(sys.argv) > 4 else ['rate-429', 'capacity-503']
    for mode in modes:
        if mode not in ('rate-429', 'capacity-503'):
            raise SystemExit('unknown mode: ' + mode)
    result = {}
    for mode in modes:
        result[mode] = run_batch(binary, webroot, mode, iterations)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
