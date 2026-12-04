import socket
from concurrent.futures import ThreadPoolExecutor


# Well-known service ports, probed in a small first batch. Many hosts
# rate-limit bursts of connection attempts, so checking these before the
# full sweep makes sure the ports that matter most are not missed.
PRIORITY_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8008,
    8080, 8443, 8888, 9200, 27017,
]

# Well-known ports get a timeout long enough for one TCP SYN
# retransmission, so a single dropped packet on a busy or lossy network
# cannot hide them. The remaining ports use a shorter timeout so large
# ranges finish in reasonable time.
PRIORITY_TIMEOUT = 3.5
CONNECT_TIMEOUT = 1.5

MAX_WORKERS = 300


def probe(ip: str, port: int, timeout: float = CONNECT_TIMEOUT) -> bool:
    """True if a TCP connection to ip:port succeeds."""

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def scan_ports(ip: str, start_port: int, end_port: int) -> list[int]:
    """Return the open TCP ports of ip in [start_port, end_port], sorted."""

    in_range = range(start_port, end_port + 1)

    first = [p for p in PRIORITY_PORTS if start_port <= p <= end_port]
    first_set = set(first)
    rest = [p for p in in_range if p not in first_set]

    open_ports = []

    for batch, timeout in ((first, PRIORITY_TIMEOUT), (rest, CONNECT_TIMEOUT)):

        if not batch:
            continue

        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(batch))) as pool:
            for port, is_open in zip(batch, pool.map(lambda p: probe(ip, p, timeout), batch)):
                if is_open:
                    open_ports.append(port)

    return sorted(open_ports)


def port_scan(ip: str, hostname: str, start_port: int, end_port: int, all_ports: list) -> list[int]:
    """Backwards-compatible wrapper: scans a range and extends all_ports."""

    open_ports = scan_ports(ip, start_port, end_port)
    all_ports.extend(open_ports)
    return open_ports
