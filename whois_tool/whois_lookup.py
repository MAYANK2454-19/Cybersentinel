import whois
import re
from datetime import datetime

from whois.parser import WhoisEntry
from whois.whois import NICClient

try:
    from whois.exceptions import PywhoisError, WhoisError
except ImportError:  # older python-whois versions
    from whois.parser import PywhoisError
    WhoisError = PywhoisError


def clean_value(value):

    if isinstance(value, list):
        return value[0]

    return value


def format_date(value):

    if isinstance(value, list):
        value = value[0]

    if isinstance(value, datetime):
        return value.strftime("%d-%m-%Y")

    if value:
        return str(value)

    return "N/A"


# Registries that IANA no longer lists a port-43 server for, but which
# still answer WHOIS queries (python-whois cannot find these on its own).
FALLBACK_SERVERS = {
    "uk": "whois.nic.uk",
}


def query_whois(domain):
    """Run the library lookup, falling back to a known registry server."""

    try:

        return whois.whois(domain)

    except WhoisError as e:

        tld = domain.rsplit(".", 1)[-1]

        server = FALLBACK_SERVERS.get(tld)

        if not server:
            raise e

        text = NICClient().whois(domain, server, 0, timeout=10)

        if not text:
            raise e

        return WhoisEntry.load(domain, text)


def whois_lookup(domain):

    domain = domain.strip().lower().rstrip(".")

    if not re.match(r"^(?!-)(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,}$", domain):

        raise Exception(
            "Please enter a valid domain name (example: google.com)."
        )

    try:

        data = query_whois(domain)

        if not data:
            raise Exception("Unable to retrieve WHOIS information.")

        # -------------------------------
        # Validate WHOIS response
        # -------------------------------

        valid = any([

            getattr(data, "registrar", None),

            getattr(data, "creation_date", None),

            getattr(data, "expiration_date", None),

            getattr(data, "name_servers", None),

            getattr(data, "domain_name", None)

        ])

        if not valid:

            raise Exception(
                "No WHOIS record exists for the supplied domain."
            )

        report = {

            "domain": clean_value(getattr(data, "domain_name", None)) or domain,

            "registrar": clean_value(getattr(data, "registrar", None)) or "N/A",

            "creation_date": format_date(getattr(data, "creation_date", None)),

            "expiration_date": format_date(getattr(data, "expiration_date", None)),

            "updated_date": format_date(getattr(data, "updated_date", None)),

            "registrant": clean_value(getattr(data, "name", None)) or "N/A",

            "organization": clean_value(getattr(data, "org", None)) or "N/A",

            "email": clean_value(getattr(data, "emails", None)) or "N/A",

            "phone": clean_value(getattr(data, "phone", None)) or "N/A",

            "address": clean_value(getattr(data, "address", None)) or "N/A",

            "city": clean_value(getattr(data, "city", None)) or "N/A",

            "state": clean_value(getattr(data, "state", None)) or "N/A",

            "country": clean_value(getattr(data, "country", None)) or "N/A",

            "zipcode": clean_value(getattr(data, "zipcode", None)) or "N/A",

            "dnssec": clean_value(getattr(data, "dnssec", None)) or "N/A",

            "status": clean_value(getattr(data, "status", None)) or "N/A",

            "name_servers": sorted(
                list(data.name_servers)
            ) if getattr(data, "name_servers", None) else []

        }

        return report

    except PywhoisError:

        raise Exception(
            "The supplied domain does not exist or WHOIS information is unavailable."
        )

    except Exception as e:

        raise Exception(
            f"WHOIS lookup failed: {e}"
        )