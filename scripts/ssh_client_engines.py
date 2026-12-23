"""Direct SSHv2 data carriers using distro-maintained open-source clients."""
import asyncio
import json
import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading


ENGINES = {'ssh-async': 'asyncssh', 'ssh-paramiko': 'paramiko'}
MAX_CHANNELS = 32


def ensure_dependency(protocol):
    module = ENGINES[protocol]
    check = ['/usr/bin/python3', '-c', 'import '+module]
    if subprocess.run(check, capture_output=True).returncode == 0:
        return
    environment = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
    install = ['apt-get', '-o', 'Acquire::Retries=1', '-o', 'Acquire::http::Timeout=15',
               'install', '-y', '--no-install-recommends', 'python3-'+module]
    try:
        result = subprocess.run(install, env=environment, capture_output=True, timeout=100)
        if result.returncode:
            subprocess.run(['apt-get', '-o', 'Acquire::Retries=1', 'update'],
                           env=environment, capture_output=True, check=True, timeout=90)
            subprocess.run(install, env=environment, capture_output=True, check=True, timeout=100)
        subprocess.run(check, capture_output=True, check=True)
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f'Cannot install python3-{module} from Ubuntu repositories; check apt connectivity') from None


def configuration(remote, folder):
    import ssh_transport as ssh
    host, port = ssh.endpoint(remote['endpoint'])
    local = int(remote['address'].rsplit(':', 1)[1])
    target = int(remote['tls_port'])
    if not 1 <= local <= 65535 or not 1 <= target <= 65535:
        raise ValueError('Invalid SSH forwarding ports')
    # Existing SSH control generated this pin from the API credential. Rewrite
    # only its alias for libraries matching the actual host and port.
    _, keytype, key = (folder/'known_hosts').read_text().strip().split()
    known_host = host if port == 22 else f'[{host}]:{port}'
    pin = folder/'library-known-hosts'
    ssh.write(pin, f'{known_host} {keytype} {key}\n')
    return {'protocol': remote['transport'], 'host': host, 'port': port, 'local_port': local,
            'target_port': target, 'identity': str(folder/'identity'), 'known_hosts': str(pin)}


async def run_async(config):
    import asyncssh
    async with asyncssh.connect(config['host'], port=config['port'], username='root',
                                 known_hosts=config['known_hosts'], client_keys=[config['identity']],
                                 agent_path=None, config=None, login_timeout=15,
                                 keepalive_interval=15, keepalive_count_max=3) as connection:
        listener = await connection.forward_local_port('127.0.0.1', config['local_port'],
                                                        '127.0.0.1', config['target_port'])
        logging.info('Authenticated SSH forwarding ready')
        try:
            await connection.wait_closed()
        finally:
            listener.close()
            await listener.wait_closed()


def pump(source, destination, stop, abort):
    try:
        while not stop.is_set():
            data = source.recv(65536)
            if not data:
                destination.shutdown(socket.SHUT_WR)
                return
            destination.sendall(data)
    except Exception:
        abort()


def forward_channel(transport, client, peer, target, slots):
    channel = None
    try:
        with client:
            channel = transport.open_channel('direct-tcpip', ('127.0.0.1', target), peer, timeout=10)
            with channel:
                stop = threading.Event()

                def abort():
                    stop.set()
                    try:
                        client.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    channel.close()

                upstream = threading.Thread(target=pump, args=(client, channel, stop, abort), daemon=True)
                upstream.start()
                pump(channel, client, stop, abort)
                upstream.join()
    except Exception as error:
        logging.warning('SSH channel failed: %s', type(error).__name__)
    finally:
        slots.release()


def run_paramiko(config):
    import paramiko
    slots = threading.BoundedSemaphore(MAX_CHANNELS)
    with socket.create_connection((config['host'], config['port']), timeout=10) as network, paramiko.SSHClient() as ssh:
        network.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for option, value in (('TCP_KEEPIDLE', 30), ('TCP_KEEPINTVL', 10), ('TCP_KEEPCNT', 3)):
            if hasattr(socket, option):
                network.setsockopt(socket.IPPROTO_TCP, getattr(socket, option), value)
        ssh.load_host_keys(config['known_hosts'])
        ssh.connect(config['host'], port=config['port'], username='root',
                    key_filename=config['identity'], allow_agent=False, look_for_keys=False,
                    timeout=10, banner_timeout=10, auth_timeout=15, sock=network)
        transport = ssh.get_transport()
        transport.set_keepalive(15)
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('127.0.0.1', config['local_port']))
            listener.listen(32)
            listener.settimeout(1)
            logging.info('Authenticated SSH forwarding ready')
            while transport.is_active():
                try:
                    client, peer = listener.accept()
                except socket.timeout:
                    continue
                if not slots.acquire(blocking=False):
                    client.close()
                    continue
                worker = threading.Thread(target=forward_channel,
                                          args=(transport, client, peer, config['target_port'], slots), daemon=True)
                worker.start()


def main():
    logging.basicConfig(level=logging.INFO, format='%(levelname)s %(message)s')
    config = json.loads(Path(sys.argv[1]).read_text())
    try:
        if config['protocol'] == 'ssh-async':
            asyncio.run(run_async(config))
        elif config['protocol'] == 'ssh-paramiko':
            run_paramiko(config)
        else:
            raise ValueError('Unsupported SSH client engine')
    except Exception as error:
        logging.error('SSH forwarding stopped: %s', type(error).__name__)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
