import re
import threading
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.message
import dns.query
import dns.resolver


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

DOMAIN_PATTERN = r"^(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,}$"

# Used only if none of the system's configured nameservers answer.
FALLBACK_NAMESERVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]

_resolver = None
_resolver_lock = threading.Lock()


def _responds(nameserver):
    """True if the nameserver answers a simple query within a second."""
    try:
        query = dns.message.make_query("example.com", "A")
        dns.query.udp(query, nameserver, timeout=1.0)
        return True
    except Exception:
        return False


def get_resolver():
    """
    Build the resolver once per process.

    Machines often list stale nameservers (old VPN or network adapters)
    that never answer; every query would wait on them first. Keep only
    the servers that respond, preserving the system's preferred order.
    """
    global _resolver

    with _resolver_lock:

        if _resolver is not None:
            return _resolver

        resolver = dns.resolver.Resolver()

        configured = list(resolver.nameservers)

        with ThreadPoolExecutor(max_workers=len(configured) or 1) as pool:
            alive = [ns for ns, ok in zip(configured, pool.map(_responds, configured)) if ok]

        resolver.nameservers = alive or FALLBACK_NAMESERVERS
        resolver.timeout = 2.0
        resolver.lifetime = 6.0

        _resolver = resolver

        return _resolver


def get_records(domain, record_type):
    """Return the records of one type, or an empty list if none exist."""

    try:

        answers = get_resolver().resolve(domain, record_type)

        return [str(answer) for answer in answers]

    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):

        return []


def dns_lookup(domain):

    domain = domain.strip().lower().rstrip(".")

    if not re.match(DOMAIN_PATTERN, domain):

        raise Exception(
            "Please enter a valid domain name (example: google.com)."
        )

    try:

        with ThreadPoolExecutor(max_workers=len(RECORD_TYPES)) as pool:

            results = list(pool.map(lambda t: get_records(domain, t), RECORD_TYPES))

        report = {"domain": domain}

        report.update(dict(zip(RECORD_TYPES, results)))

        if not any(results):

            raise Exception(
                "DNS server returned no records."
            )

        return report

    except dns.resolver.NXDOMAIN:

        raise Exception(
            "The domain does not exist."
        )

    except dns.resolver.NoNameservers:

        raise Exception(
            "No DNS nameservers are available."
        )

    except Exception as e:

        raise Exception(
            f"DNS lookup failed: {e}"
        )
