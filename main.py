import os
import re
import socket
from urllib.parse import urlsplit

from flask import Flask, render_template, request, send_from_directory

from scanner.scanner import run_scan
from ping_tool.ping import ping_host
from whois_tool.whois_lookup import whois_lookup as whois_service
from dns_tool.dns_lookup import dns_lookup as dns_service
from ssl_analyzer.ssl_lookup import analyze_ssl as ssl_service
from security_headers.headers import analyze_headers as headers_service
from geolocation.geolocation import ip_lookup as geo_service
from subdomain_finder.subfinder import find_subdomains as subdomain_service
from unified_scanner.unified import unified_scan
from attack_surface_mapper.asm import run_attack_surface


app = Flask(__name__)

# On the public Vercel deployment (Vercel sets VERCEL=1) each port scan is
# capped, so the hosted demo cannot be used for large scans of third parties.
# Running locally there is no cap: the full 1-65535 range is available.
PUBLIC_DEPLOYMENT = os.environ.get("VERCEL") == "1"
MAX_PORTS_PER_SCAN = 1000 if PUBLIC_DEPLOYMENT else None


# ---------------------------------------------------------------
# Tool registry – drives the sidebar, dashboard and page headers
# ---------------------------------------------------------------

TOOLS = [
    {
        "endpoint": "unified", "path": "/unified", "icon": "layers",
        "name": "Unified Scanner", "category": "Orchestration",
        "desc": "Run several modules against one target and get a single consolidated report.",
        "level": "Advanced", "time": "Varies",
        "keywords": "unified all automation combined report",
    },
    {
        "endpoint": "portscan", "path": "/portscan", "icon": "radar",
        "name": "Port Scanner", "category": "Network",
        "desc": "Find open TCP ports, identify services and grab HTTP banners.",
        "level": "Basic", "time": "15–20 s",
        "keywords": "port tcp banner services network",
    },
    {
        "endpoint": "ping", "path": "/ping", "icon": "activity",
        "name": "Ping Analyzer", "category": "Network",
        "desc": "Check reachability and measure TCP round-trip latency and jitter.",
        "level": "Basic", "time": "< 5 s",
        "keywords": "ping latency reachability rtt jitter network",
    },
    {
        "endpoint": "geolocation", "path": "/geo", "icon": "globe",
        "name": "IP Geolocation", "category": "Intelligence",
        "desc": "Locate an IP address or domain: country, city, ISP, organisation and timezone.",
        "level": "Basic", "time": "< 3 s",
        "keywords": "geo ip location isp country",
    },
    {
        "endpoint": "whois_look", "path": "/whois", "icon": "file",
        "name": "WHOIS Lookup", "category": "Intelligence",
        "desc": "Registrar, registration dates, contacts and name servers for a domain.",
        "level": "Basic", "time": "< 3 s",
        "keywords": "whois registrar domain registration",
    },
    {
        "endpoint": "dns_look", "path": "/dns", "icon": "server",
        "name": "DNS Enumeration", "category": "Intelligence",
        "desc": "Collect A, AAAA, MX, NS, TXT, CNAME and SOA records.",
        "level": "Intermediate", "time": "< 5 s",
        "keywords": "dns records mx ns txt a aaaa soa cname",
    },
    {
        "endpoint": "subdomain", "path": "/subdomain", "icon": "branch",
        "name": "Subdomain Finder", "category": "Discovery",
        "desc": "Discover subdomains from CT logs and passive DNS, then verify which are live.",
        "level": "Intermediate", "time": "10–30 s",
        "keywords": "subdomain enumeration crt.sh assets discovery",
    },
    {
        "endpoint": "ssl_look", "path": "/ssl", "icon": "lock",
        "name": "SSL Inspector", "category": "Web Security",
        "desc": "Inspect the TLS certificate: issuer, validity window, SANs and protocol.",
        "level": "Basic", "time": "< 5 s",
        "keywords": "ssl tls certificate https",
    },
    {
        "endpoint": "security_headers", "path": "/headers", "icon": "shield",
        "name": "Security Headers", "category": "Web Security",
        "desc": "Grade a site's HTTP security headers and flag missing protections.",
        "level": "Intermediate", "time": "< 5 s",
        "keywords": "http security headers csp hsts web",
    },
]

TOOLS_BY_ENDPOINT = {tool["endpoint"]: tool for tool in TOOLS}


@app.context_processor
def inject_tools():
    return {
        "MAX_PORTS_PER_SCAN": MAX_PORTS_PER_SCAN,
        "TOOLS": TOOLS,
        "current_tool": TOOLS_BY_ENDPOINT.get(request.endpoint),
    }


@app.template_filter("as_set")
def as_set(values):
    """Turn a list into a set for fast membership checks in templates."""
    return set(values or [])


def clean_target(value):
    """
    Reduce whatever the user typed to a bare host name or IP.

    Accepts things people paste in practice, e.g.
    "https://www.example.com/path?q=1", "Example.com:443", "github.com."
    """
    value = (value or "").strip()

    if not value:
        return ""

    if "://" not in value:
        value = "//" + value  # let urlsplit treat it as a network location

    try:
        host = urlsplit(value).hostname or ""
    except ValueError:
        host = ""

    return host.strip().lower().rstrip(".")


IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def resolve_to_ip(target):
    """Return target if it is an IPv4 address, otherwise resolve it."""
    if not target or IPV4.match(target):
        return target
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError(f"Unable to resolve '{target}' to an IP address.")


def check_port_budget(start_port, end_port):
    """Refuse ranges larger than the public deployment allows."""
    if MAX_PORTS_PER_SCAN is None:
        return
    try:
        count = int(end_port) - int(start_port) + 1
    except (TypeError, ValueError):
        return  # the scanner itself reports malformed ports
    if count > MAX_PORTS_PER_SCAN:
        raise ValueError(
            f"The public demo scans up to {MAX_PORTS_PER_SCAN:,} ports at a time "
            f"(you asked for {count:,}). Choose a smaller range, or run CyberSentinel "
            "locally to scan all 65,535 ports."
        )


def error_page(message, status=200):
    return render_template("error.html", message=message), status


def friendly(e):
    """Return the exception text, or a fallback if it is empty."""
    text = str(e).strip()
    return text or "An unexpected error occurred."


# ---------------------------------------------------------------
# Routes
# ---------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/portscan", methods=["GET", "POST"])
def portscan():

    if request.method == "POST":

        try:

            hostname = clean_target(request.form.get("hostname"))

            if not hostname:
                raise ValueError("Please enter a valid hostname.")

            try:
                start_port = int(request.form.get("start_port", ""))
                end_port = int(request.form.get("end_port", ""))
            except ValueError:
                raise ValueError("Start and end ports must be whole numbers between 1 and 65535.")

            check_port_budget(start_port, end_port)

            report = run_scan(hostname, start_port, end_port)

            return render_template("result.html", report=report)

        except Exception as e:
            return error_page(friendly(e))

    return render_template("portscan.html")


@app.route("/ping", methods=["GET", "POST"])
def ping():

    if request.method == "POST":

        try:

            hostname = clean_target(request.form.get("hostname"))

            if not hostname:
                raise ValueError("Please enter a valid hostname or IP address.")

            report = ping_host(hostname)

            return render_template("ping_result.html", report=report)

        except Exception as e:
            return error_page(friendly(e))

    return render_template("ping.html")


@app.route("/geo", methods=["GET", "POST"])
def geolocation():

    if request.method == "POST":

        try:

            ip = resolve_to_ip(clean_target(request.form.get("ip")))

            if not ip:
                raise ValueError("Please enter a valid IP address.")

            report = geo_service(ip)

            return render_template("geolocation_result.html", report=report)

        except Exception as e:
            return error_page(friendly(e))

    return render_template("geolocation.html")


@app.route("/subdomain", methods=["GET", "POST"])
def subdomain():

    if request.method == "POST":

        try:

            domain = clean_target(request.form.get("domain"))

            if not domain:
                raise ValueError("Please enter a valid domain.")

            report = subdomain_service(domain)

            return render_template("subdomain_result.html", report=report)

        except Exception as e:
            return error_page(friendly(e))

    return render_template("subdomain.html")


@app.route("/whois", methods=["GET", "POST"])
def whois_look():

    if request.method == "POST":

        try:

            domain = clean_target(request.form.get("domain"))

            if not domain:
                raise ValueError("Please enter a valid domain.")

            report = whois_service(domain)

            return render_template("whois_result.html", report=report)

        except Exception as e:
            return error_page(friendly(e))

    return render_template("whois_index.html")


@app.route("/dns", methods=["GET", "POST"])
def dns_look():

    if request.method == "POST":

        try:

            domain = clean_target(request.form.get("domain"))

            if not domain:
                raise ValueError("Please enter a valid domain.")

            report = dns_service(domain)

            return render_template("dns_result.html", report=report)

        except Exception as e:
            return error_page(friendly(e))

    return render_template("dns_index.html")


@app.route("/ssl", methods=["GET", "POST"])
def ssl_look():

    if request.method == "POST":

        try:

            domain = clean_target(request.form.get("domain"))

            if not domain:
                raise ValueError("Please enter a valid domain.")

            report = ssl_service(domain)

            if isinstance(report, dict) and "error" in report:
                return error_page(report["error"])

            return render_template("ssl_result.html", report=report)

        except Exception as e:
            print(f"[SSL ERROR] {e}")
            return error_page(friendly(e))

    return render_template("ssl_index.html")


@app.route("/headers", methods=["GET", "POST"])
def security_headers():

    if request.method == "POST":

        try:

            domain = clean_target(request.form.get("domain"))

            if not domain:
                raise ValueError("Please enter a valid domain.")

            report = headers_service(domain)

            if isinstance(report, dict) and "error" in report:
                return error_page(report["error"])

            return render_template("headers_result.html", report=report)

        except Exception as e:
            print(f"[HEADERS ERROR] {e}")
            return error_page(friendly(e))

    return render_template("headers_index.html")


@app.route("/unified", methods=["GET", "POST"])
def unified():

    if request.method == "POST":

        try:

            target = clean_target(request.form.get("target"))
            modules = request.form.getlist("modules")
            start_port = request.form.get("start_port", "").strip() or "1"
            end_port = request.form.get("end_port", "").strip() or "1000"

            if not target:
                raise ValueError("Please enter a target domain or hostname.")

            if not modules:
                raise ValueError("Select at least one module to run.")

            if "ports" in modules:
                check_port_budget(start_port, end_port)

            report = unified_scan(target, modules, start_port, end_port)

            return render_template("unified_result.html", report=report)

        except Exception as e:
            return error_page(friendly(e))

    return render_template("unified_index.html")


ASM_PROFILES = {
    "quick": ["ping", "dns", "whois", "ssl", "headers"],
    "standard": ["ping", "dns", "whois", "ssl", "headers", "geo", "subdomains", "technology", "ports"],
    "deep": ["ping", "dns", "whois", "ssl", "headers", "geo", "subdomains", "technology", "ports"],
}


@app.route("/attack-surface", methods=["GET", "POST"])
def attack_surface():

    if request.method == "POST":

        try:

            domain = clean_target(request.form.get("domain"))

            if not domain:
                raise ValueError("Please enter a valid domain.")

            profile = request.form.get("profile", "quick")
            modules = ASM_PROFILES.get(profile, ASM_PROFILES["deep"])

            report = run_attack_surface(domain, modules)

            return render_template("attack_surface_result.html", report=report)

        except Exception as e:
            return error_page(friendly(e))

    return render_template("attack_surface.html")


@app.route("/favicon.ico")
def favicon():
    # Browsers request /favicon.ico at the site root regardless of <link> tags.
    return send_from_directory(
        os.path.join(app.static_folder, "images"),
        "favicon.ico",
        mimetype="image/vnd.microsoft.icon",
    )


@app.route("/test-error")
def test_error():
    return render_template("error.html", message="Unable to resolve the target host.")


@app.errorhandler(404)
def not_found(_):
    return error_page("The page you requested does not exist.", 404)


@app.errorhandler(500)
def server_error(_):
    return error_page("Something went wrong on the server. Please try again.", 500)


if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", 4000)),
        debug=os.environ.get("FLASK_DEBUG", "0") == "1",
    )
