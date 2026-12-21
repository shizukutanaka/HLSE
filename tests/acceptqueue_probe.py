#!/usr/bin/env python3
"""Measurement probe for accept-loop rejection cleanup-queue overflow.

Usage: acceptqueue_probe.py [server-binary] [webroot] [mode,...] [shape,...]
       [arrival,...] [--lifetime KIND,...]

The accept loop writes 429/503 before reading the request, half-closes its
write side, and hands the bounded final-close drain to one cleanup worker
behind a fixed-size queue. This harness creates an externally controlled
rejection precondition, then exceeds that queue with connections whose writers
remain open. It records response bytes, write-side errors, accept latency, and
optionally server-side socket lifetimes. It is a measurement harness, not a
classifier: counts are printed rather than reduced to a pass/fail guess.
"""
import argparse
import json
import os
import select
import socket
import threading
import time
from collections import Counter

import acceptloop_probe as base

BURST_COUNT = 140
HALFCLOSE_DELAY_S = 0.1
READ_TIMEOUT_S = 4.0
DRIP_INTERVAL_S = 0.025

EXPECTED_BODIES = {
    'rate-429': b'{"error":"rate limit exceeded, slow down"}',
    'capacity-503': b'{"error":"server busy, try again shortly"}',
}
EXPECTED_STATUSES = {
    'rate-429': 429,
    'capacity-503': 503,
}


def wire_for(shape):
    if shape == 'none':
        return b''
    if shape == 'one':
        return b'x'
    if shape in ('small', 'max', 'wirecap-over'):
        body_len = {'small': 32, 'max': 65536, 'wirecap-over': 74000}[shape]
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Content-Length: ' + str(body_len).encode('ascii') + b'\r\n'
                b'\r\n' + b'x' * body_len)
    if shape == 'chunked-max-1byte':
        # A valid maximum-size decoded JSON body encoded one byte per chunk.
        # Its wire length is deliberately far above MAX_HEADER + MAX_BODY even
        # though the server accepts the framed request itself.
        prefix = b'{"url":"https://github.com","pad":"'
        suffix = b'"}'
        raw = prefix + b'a' * (65536 - len(prefix) - len(suffix)) + suffix
        encoded = b''.join(b'1\r\n' + bytes((c,)) + b'\r\n' for c in raw) + b'0\r\n\r\n'
        return (b'POST /api/v1/scan/url HTTP/1.1\r\n'
                b'Host: 127.0.0.1\r\n'
                b'Transfer-Encoding: chunked\r\n'
                b'\r\n' + encoded)
    raise ValueError(shape)


class ResponseReader(threading.Thread):
    def __init__(self, sock):
        super().__init__(daemon=True)
        self.sock = sock
        self.data = b''
        self.error = None
        self.eof = False
        self.elapsed_ms = None

    def run(self):
        started = time.monotonic()
        deadline = started + READ_TIMEOUT_S
        self.sock.setblocking(False)
        while time.monotonic() < deadline:
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
                    self.eof = True
                    break
                self.data += chunk
                continue
            except BlockingIOError:
                pass
            except OSError as exc:
                self.error = type(exc).__name__ + ':' + str(exc.errno)
                break
            remaining = deadline - time.monotonic()
            try:
                select.select([self.sock], [], [], min(0.05, max(0.0, remaining)))
            except (OSError, ValueError) as exc:
                self.error = 'select:' + type(exc).__name__
                break
        self.elapsed_ms = (time.monotonic() - started) * 1000.0
        if not self.eof and self.error is None:
            self.error = 'timeout'


def parse_response(data):
    if b'\r\n\r\n' not in data:
        return None, None, b''
    head, body = data.split(b'\r\n\r\n', 1)
    lines = head.split(b'\r\n')
    try:
        status = int(lines[0].split(b' ', 2)[1])
    except (IndexError, ValueError):
        status = None
    length = None
    for line in lines[1:]:
        if line.lower().startswith(b'content-length:'):
            try:
                length = int(line.split(b':', 1)[1].strip())
            except ValueError:
                pass
    return status, length, body


def classify_response(reader, mode):
    status, length, body = parse_response(reader.data)
    exact = (status == EXPECTED_STATUSES[mode] and
             length == len(EXPECTED_BODIES[mode]) and body == EXPECTED_BODIES[mode])
    if exact and reader.eof and reader.error is None:
        return 'clean-complete'
    if exact and reader.error:
        return 'complete-then-' + reader.error.split(':', 1)[0]
    if reader.error:
        return ('partial-' if reader.data else 'empty-') + reader.error.split(':', 1)[0]
    if reader.eof:
        return 'incomplete-eof'
    return 'timeout'


def send_shape(sock, wire):
    if not wire:
        return None
    try:
        sock.sendall(wire)
        return None
    except OSError as exc:
        return type(exc).__name__ + ':' + str(exc.errno)


def trickle_shape(sock, wire, errors, index):
    try:
        if not wire:
            return
        for pos in range(0, len(wire), 1024):
            sock.sendall(wire[pos:pos + 1024])
            time.sleep(0.002)
    except OSError as exc:
        errors[index] = type(exc).__name__ + ':' + str(exc.errno)


def open_burst(port, wire, arrival, burst_count):
    socks = []
    send_errors = []
    started = time.monotonic()
    for _ in range(burst_count):
        s = socket.create_connection(('127.0.0.1', port), timeout=2)
        s.settimeout(2)
        socks.append(s)
        if arrival == 'preloaded':
            send_errors.append(send_shape(s, wire))
        else:
            send_errors.append(None)
    connect_ms = (time.monotonic() - started) * 1000.0

    threads = []
    if arrival == 'late80':
        time.sleep(0.08)
        for i, s in enumerate(socks):
            send_errors[i] = send_shape(s, wire)
    elif arrival == 'trickle':
        for i, s in enumerate(socks):
            thread = threading.Thread(target=trickle_shape,
                                      args=(s, wire, send_errors, i), daemon=True)
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join(timeout=READ_TIMEOUT_S)
    elif arrival != 'preloaded':
        raise ValueError(arrival)
    send_ms = (time.monotonic() - started) * 1000.0
    return socks, send_errors, connect_ms, send_ms


def halfclose_all(socks):
    errors = []
    for s in socks:
        try:
            s.shutdown(socket.SHUT_WR)
            errors.append(None)
        except OSError as exc:
            errors.append(type(exc).__name__ + ':' + str(exc.errno))
    return errors


def read_all(socks):
    readers = [ResponseReader(s) for s in socks]
    for reader in readers:
        reader.start()
    for reader in readers:
        reader.join(READ_TIMEOUT_S + 1.0)
    return readers


def counter_with_ok(values):
    return dict(Counter('ok' if value is None else value for value in values))


def one_sentinel_latency(port, mode):
    s = socket.create_connection(('127.0.0.1', port), timeout=2)
    s.settimeout(2)
    started = time.monotonic()
    data = b''
    error = None
    eof = False
    try:
        s.sendall(b'z')
    except OSError as exc:
        error = 'send:' + type(exc).__name__ + ':' + str(exc.errno)
    while True:
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            error = (error + ',' if error else '') + 'recv:timeout'
            break
        except OSError as exc:
            error = (error + ',' if error else '') + 'recv:' + type(exc).__name__ + ':' + str(exc.errno)
            break
        if not chunk:
            eof = True
            break
        data += chunk
    elapsed_ms = (time.monotonic() - started) * 1000.0
    s.close()
    status, length, body = parse_response(data)
    exact = (status == EXPECTED_STATUSES[mode] and
             length == len(EXPECTED_BODIES[mode]) and body == EXPECTED_BODIES[mode])
    return {'ms': round(elapsed_ms, 3), 'exact': exact, 'eof': eof,
            'error': error or '-'}


def prepare_rejection_mode(port, mode):
    if mode == 'rate-429':
        base.consume_rate_window(port)
        return None
    if mode == 'capacity-503':
        return base.open_capacity_fillers(port)
    raise ValueError(mode)


def cleanup_rejection_mode(state):
    if state is not None:
        fillers, stop, thread = state
        base.close_capacity_fillers(fillers, stop, thread)


def measure_delivery(binary, webroot, mode, shape, arrival, burst_count,
                     prime_worker=False):
    port = base.unused_port()
    proc, log = base.start_server(binary, webroot, port)
    state = None
    socks = []
    prime = None
    try:
        state = prepare_rejection_mode(port, mode)
        wire = wire_for(shape)
        if prime_worker:
            prime = socket.create_connection(('127.0.0.1', port), timeout=2)
            prime.sendall(b't')
            time.sleep(0.01)
        socks, send_errors, connect_ms, send_ms = open_burst(port, wire, arrival, burst_count)

        latency = []
        for _ in range(5):
            latency.append(one_sentinel_latency(port, mode))

        time.sleep(HALFCLOSE_DELAY_S)
        shutdown_errors = halfclose_all(socks)
        readers = read_all(socks)
        outcomes = [classify_response(reader, mode) for reader in readers]
        write_bad = [i for i, pair in enumerate(zip(send_errors, shutdown_errors))
                     if pair[0] is not None or pair[1] is not None]
        return {
            'burst_count': burst_count,
            'prime_worker': prime_worker,
            'wire_bytes': len(wire),
            'connect_ms': round(connect_ms, 3),
            'send_ms': round(send_ms, 3),
            'response_counts': dict(Counter(outcomes)),
            'send_errors': counter_with_ok(send_errors),
            'shutdown_errors': counter_with_ok(shutdown_errors),
            'write_bad_count': len(write_bad),
            'write_bad_indices': write_bad,
            'first_write_bad_index': write_bad[0] if write_bad else None,
            'sentinel_latency': latency,
            'reader_elapsed_ms_max': round(max(r.elapsed_ms or 0.0 for r in readers), 3),
        }
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        if prime is not None:
            try:
                prime.close()
            except OSError:
                pass
        cleanup_rejection_mode(state)
        base.stop_server(proc, log)


def tcp_server_inodes(client_ports, server_port):
    wanted = set(client_ports)
    result = {}
    for path in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            lines = open(path, encoding='ascii').read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            try:
                local_port = int(parts[1].split(':')[1], 16)
                remote_port = int(parts[2].split(':')[1], 16)
            except (IndexError, ValueError):
                continue
            if local_port == server_port and remote_port in wanted:
                result[remote_port] = 'socket:[' + parts[9] + ']'
    return [result.get(client_port) for client_port in client_ports]


def server_socket_links(pid):
    base_dir = '/proc/%d/fd' % pid
    result = set()
    try:
        names = os.listdir(base_dir)
    except OSError:
        return result
    for name in names:
        try:
            result.add(os.readlink(os.path.join(base_dir, name)))
        except OSError:
            pass
    return result


def drip_socket(sock, stop):
    while not stop.is_set():
        try:
            sock.send(b'y')
        except OSError:
            return
        stop.wait(DRIP_INTERVAL_S)


def measure_lifetime(binary, webroot, mode, kind, burst_count):
    port = base.unused_port()
    proc, log = base.start_server(binary, webroot, port)
    state = None
    socks = []
    stop = threading.Event()
    threads = []
    try:
        state = prepare_rejection_mode(port, mode)
        wire = wire_for('one')
        socks, _, connect_ms, _ = open_burst(port, wire, 'preloaded', burst_count)
        if kind == 'drip':
            for s in socks:
                thread = threading.Thread(target=drip_socket, args=(s, stop), daemon=True)
                thread.start()
                threads.append(thread)
        elif kind != 'idle':
            raise ValueError(kind)

        started = time.monotonic()
        time.sleep(0.02)
        client_ports = [s.getsockname()[1] for s in socks]
        inodes = tcp_server_inodes(client_ports, port)
        duration = 1.2 if kind == 'drip' else 7.2
        states = ['never-seen'] * len(socks)
        first_seen = [None] * len(socks)
        closed_ms = [None] * len(socks)
        while time.monotonic() - started < duration:
            links = server_socket_links(proc.pid)
            now_ms = (time.monotonic() - started) * 1000.0
            for i, inode in enumerate(inodes):
                if inode is None:
                    continue
                if inode in links:
                    if states[i] == 'never-seen':
                        states[i] = 'present'
                        first_seen[i] = round(now_ms, 1)
                elif states[i] == 'present':
                    states[i] = 'closed'
                    closed_ms[i] = round(now_ms, 1)
            time.sleep(0.005)
        for i, state_name in enumerate(states):
            if state_name == 'present':
                states[i] = 'still-present'
        latency = []
        for _ in range(3):
            latency.append(one_sentinel_latency(port, mode))
        return {
            'burst_count': burst_count,
            'connect_ms': round(connect_ms, 3),
            'tcp_inodes_found': sum(inode is not None for inode in inodes),
            'state_counts': dict(Counter(states)),
            'first_seen_ms': first_seen,
            'closed_ms': closed_ms,
            'sampled_duration_ms': int(duration * 1000),
            'sentinel_latency_after_window': latency,
        }
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=0.2)
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        cleanup_rejection_mode(state)
        base.stop_server(proc, log)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', nargs='?', default='./hlse-server')
    parser.add_argument('webroot', nargs='?', default='./web')
    parser.add_argument('modes', nargs='?', default='rate-429,capacity-503')
    parser.add_argument('shapes', nargs='?', default='none,one,small,max')
    parser.add_argument('arrivals', nargs='?', default='preloaded')
    parser.add_argument('--burst-count', type=int, default=BURST_COUNT)
    parser.add_argument('--prime-worker', action='store_true',
                        help='occupy the cleanup worker before the measured burst')
    parser.add_argument('--lifetime', default='',
                        help='comma-separated idle,drip lifetime measurements')
    args = parser.parse_args()

    modes = args.modes.split(',') if args.modes else []
    shapes = args.shapes.split(',') if args.shapes else []
    arrivals = args.arrivals.split(',') if args.arrivals else []
    for mode in modes:
        if mode not in EXPECTED_STATUSES:
            raise SystemExit('unknown mode: ' + mode)
    result = {'delivery': {}, 'lifetime': {}}
    for mode in modes:
        result['delivery'][mode] = {}
        for shape in shapes:
            result['delivery'][mode][shape] = {}
            for arrival in arrivals:
                result['delivery'][mode][shape][arrival] = measure_delivery(
                    args.binary, args.webroot, mode, shape, arrival,
                    args.burst_count, args.prime_worker)
    for kind in [x for x in args.lifetime.split(',') if x]:
        result['lifetime'][kind] = {}
        for mode in modes:
            result['lifetime'][kind][mode] = measure_lifetime(
                args.binary, args.webroot, mode, kind, args.burst_count)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
