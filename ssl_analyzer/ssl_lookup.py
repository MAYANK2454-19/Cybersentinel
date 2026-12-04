import os
import re
import socket
import ssl
import tempfile
from datetime import datetime, timezone

try:
    import certifi
    CA_FILE = certifi.where()
except ImportError:
    CA_FILE = None

UTC = timezone.utc


def validate_domain(domain):

    domain = domain.strip().lower().rstrip(".")

    pattern = r"^(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,}$"

    if not re.match(pattern, domain):

        raise Exception(
            "Please enter a valid domain name."
        )

    return domain


def fetch_verified(domain):
    """Handshake with full verification. Returns (cert dict, TLS version)."""

    context = ssl.create_default_context(cafile=CA_FILE)

    with socket.create_connection((domain, 443), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as ssock:
            return ssock.getpeercert(), ssock.version()


def fetch_unverified(domain):
    """
    Handshake without verification so an invalid certificate
    (expired, self-signed, wrong host) can still be inspected.
    """

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((domain, 443), timeout=5) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as ssock:
            der = ssock.getpeercert(binary_form=True)
            version = ssock.version()

    # getpeercert() is empty for unverified peers, so decode the DER
    # certificate through a temporary PEM file using CPython's decoder.
    pem = ssl.DER_cert_to_PEM_cert(der)

    handle = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)

    try:
        handle.write(pem)
        handle.close()
        cert = ssl._ssl._test_decode_cert(handle.name)
    finally:
        os.unlink(handle.name)

    return cert, version


def build_report(domain, cert, version, verified, verify_error):

    issuer = dict(x[0] for x in cert["issuer"])

    subject = dict(x[0] for x in cert["subject"])

    start_date = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")

    end_date = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")

    days_remaining = (end_date.replace(tzinfo=UTC) - datetime.now(UTC)).days

    san = [entry[1] for entry in cert.get("subjectAltName", [])]

    return {

        "domain": domain,

        "subject": subject.get("commonName", "N/A"),

        "issuer": issuer.get("commonName", issuer.get("organizationName", "N/A")),

        "issuer_org": issuer.get("organizationName", "N/A"),

        "valid_from": start_date.strftime("%d-%m-%Y"),

        "valid_until": end_date.strftime("%d-%m-%Y"),

        "days_remaining": days_remaining,

        "tls_version": version,

        "san": san,

        "verified": verified,

        "verify_error": verify_error

    }


def analyze_ssl(domain):

    domain = validate_domain(domain)

    try:

        try:

            cert, version = fetch_verified(domain)

            return build_report(domain, cert, version, True, None)

        except ssl.SSLCertVerificationError as e:

            reason = (e.verify_message or "certificate verification failed").rstrip(".").capitalize()

            cert, version = fetch_unverified(domain)

            return build_report(domain, cert, version, False, reason)

    except socket.gaierror:

        raise Exception(
            "Unable to resolve the supplied domain."
        )

    except (TimeoutError, socket.timeout):

        raise Exception(
            "Connection timed out while retrieving the SSL certificate."
        )

    except ConnectionRefusedError:

        raise Exception(
            "The HTTPS service is unavailable on the target (port 443 refused)."
        )

    except ssl.SSLError as e:

        raise Exception(
            f"TLS handshake failed: {e.reason or e}"
        )

    except Exception as e:

        raise Exception(
            f"SSL inspection failed: {e}"
        )


if __name__ == "__main__":

    print(
        analyze_ssl("google.com")
    )
