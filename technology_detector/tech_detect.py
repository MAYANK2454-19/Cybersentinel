import re

import requests


# Each technology is detected from specific markers in the HTML or the
# response headers, not loose words (e.g. "vue" also matches "revenue").
HTML_SIGNATURES = {
    "WordPress": [r"/wp-content/", r"/wp-includes/", r'name="generator" content="wordpress'],
    "Drupal": [r"drupal-settings-json", r"/sites/default/files/", r'content="drupal'],
    "Joomla": [r'content="joomla', r"/media/jui/", r"/components/com_"],
    "Shopify": [r"cdn\.shopify\.com", r"shopify\.theme"],
    "Wix": [r"static\.wixstatic\.com", r"wix-warmup-data"],
    "React": [r"data-reactroot", r"react-dom(\.production)?(\.min)?\.js", r"__react"],
    "Next.js": [r"/_next/static/", r'id="__next"'],
    "Nuxt": [r"/_nuxt/", r'id="__nuxt"'],
    "Vue.js": [r"vue(\.runtime)?(\.global)?(\.prod)?(\.min)?\.js", r"\bdata-v-[0-9a-f]{6,}", r"__vue"],
    "Angular": [r"\bng-version=", r"angular(\.min)?\.js", r"\bng-app\b"],
    "Svelte": [r"\bsvelte-[a-z0-9]{5,}\b"],
    "Bootstrap": [r"bootstrap(\.bundle)?(\.min)?\.(css|js)"],
    "Tailwind CSS": [r"tailwind(css)?(\.min)?\.css", r"cdn\.tailwindcss\.com"],
    "jQuery": [r"jquery[-.]?(\d[\d.]*)?(\.min)?\.js"],
    "Google Analytics": [r"google-analytics\.com/", r"googletagmanager\.com/gtag/"],
    "Google Tag Manager": [r"googletagmanager\.com/gtm\.js"],
    "Hotjar": [r"static\.hotjar\.com"],
    "Font Awesome": [r"font-?awesome"],
}

HEADER_SIGNATURES = {
    "Cloudflare": lambda h: "cloudflare" in h.get("server", "") or "cf-ray" in h,
    "Express": lambda h: "express" in h.get("x-powered-by", ""),
    "PHP": lambda h: "php" in h.get("x-powered-by", ""),
    "ASP.NET": lambda h: "asp.net" in h.get("x-powered-by", "") or "x-aspnet-version" in h,
    "Vercel": lambda h: "vercel" in h.get("server", "") or "x-vercel-id" in h,
    "Netlify": lambda h: "netlify" in h.get("server", "") or "x-nf-request-id" in h,
    "Amazon CloudFront": lambda h: "x-amz-cf-id" in h,
    "Fastly": lambda h: "x-fastly-request-id" in h or "fastly" in h.get("x-served-by", ""),
    "Akamai": lambda h: "akamai" in h.get("server", "") or "x-akamai-transformed" in h,
}


def detect_technology(domain):

    url = "https://" + domain

    technologies = []

    try:

        response = requests.get(
            url,
            timeout=10,
            headers={"User-Agent": "Mozilla/5.0 (CyberSentinel technology detector)"}
        )

        html = response.text.lower()

        headers = {k.lower(): v.lower() for k, v in response.headers.items()}

        server = response.headers.get("Server", "")

        if server:
            technologies.append("Server : " + server)

        powered = response.headers.get("X-Powered-By")

        if powered:
            technologies.append(powered)

        for tech, check in HEADER_SIGNATURES.items():

            if check(headers):
                technologies.append(tech)

        for tech, patterns in HTML_SIGNATURES.items():

            if any(re.search(p, html) for p in patterns):
                technologies.append(tech)

        return {

            "domain": domain,

            "technologies": sorted(set(technologies))

        }

    except Exception as e:

        return {

            "error": str(e)

        }
