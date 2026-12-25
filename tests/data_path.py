"""Actual SOCKS transfer and observed egress-address verification."""
import socket
import struct
import threading
import time

def exact(conn, count):
    data = bytearray()
    while len(data) < count:
        part = conn.recv(count-len(data))
        assert part, 'Unexpected EOF in actual BackPack data path'
        data.extend(part)
    return bytes(data)


def transfer(port, exit_ip, size=1024*1024):
    with socket.socket() as listener:
        listener.bind(('11.79.0.1', 0));listener.listen();listener.settimeout(20)
        seen, errors = [], []
        def echo():
            try:
                conn, addr = listener.accept()
                seen.append(addr[0])
                with conn:
                    conn.settimeout(25)
                    assert exact(conn, 1) == b'x'
                    assert exact(conn, size) == b'u'*size
                    conn.sendall(b'b'*size)
            except BaseException as error:
                errors.append(error)
        worker = threading.Thread(target=echo, daemon=True);worker.start()
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=15) as conn:
                conn.settimeout(30);conn.sendall(b'\x05\x01\x00');assert exact(conn, 2) == b'\x05\x00'
                conn.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('11.79.0.1')+struct.pack('!H', listener.getsockname()[1]))
                assert exact(conn, 10)[1] == 0
                conn.sendall(b'x')
                conn.sendall(b'u'*size)
                time.sleep(0.25)
                remaining = size
                while remaining:
                    part = conn.recv(min(65536, remaining))
                    assert part and part == b'b'*len(part)
                    remaining -= len(part)
        finally:
            worker.join(timeout=5)
        assert not errors, errors
        assert seen == [exit_ip], seen


def udp_transfer(port, exit_ip, destination='11.79.0.1'):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        echo.bind((destination, 0))
        echo.settimeout(15)
        client.settimeout(15)
        with socket.create_connection(('127.0.0.1', port), timeout=10) as control:
            control.sendall(b'\x05\x01\x00')
            assert exact(control, 2) == b'\x05\x00'
            control.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
            reply = exact(control, 10)
            assert reply[:4] == b'\x05\x00\x00\x01', reply
            relay = (socket.inet_ntoa(reply[4:8]), struct.unpack('!H', reply[8:])[0])
            header = b'\x00\x00\x00\x01'+socket.inet_aton(destination)+struct.pack('!H', echo.getsockname()[1])
            source = None
            for i in range(4):
                packet = bytes([i])*1200
                client.sendto(header+packet, relay)
                data, peer = echo.recvfrom(65535)
                assert data == packet and peer[0] == exit_ip, peer
                if source is None: source = peer
                assert peer == source, 'UDP source port changed'
                echo.sendto(data, peer)
                assert client.recvfrom(65535)[0] == header+packet
