
import os
import re
import ipaddress
import socket
import ssl
import json
import sqlite3
import asyncio
import base64
import http.client
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
import dns.resolver
import dns.reversename

from dotenv import load_dotenv
from groq import Groq

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field


# =========================================================
# 1. CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=True)

MODEL = (
    os.getenv("GROQ_MODEL", "qwen/qwen3.8-27b").strip()
    or "qwen/qwen3.8-27b"
)

VIRUSTOTAL_API_KEY = os.getenv(
    "VIRUSTOTAL_API_KEY", ""
).strip()

VIRUSTOTAL_BASE_URL = "https://www.virustotal.com/api/v3"

DB_PATH = BASE_DIR / "cybersec.db"

NETWORK_TIMEOUT = 6
DNS_TIMEOUT = 3


def get_groq_client():
    """Create the Groq client only when an AI request is made."""

    api_key = os.getenv("GROQ_API_KEY", "").strip()

    if not api_key or api_key in {
        "your_groq_api_key_here",
        "YOUR_GROQ_API_KEY"
    }:
        raise RuntimeError(
            "Groq API key is missing. Add your key to the .env file."
        )

    return Groq(
        api_key=api_key,
        timeout=60.0,
        max_retries=1
    )


app = FastAPI(title="CyberSec AI Intelligence Platform")


# =========================================================
# 2. DATABASE
# =========================================================

def db_connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db_connect() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS conversations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL,
                text TEXT NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                url TEXT NOT NULL,
                risk_score INTEGER,
                risk_level TEXT,
                result_json TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_conversations_user_session
            ON conversations(username, session_id, id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_user_id
            ON scans(username, id)
        """)


init_db()


# =========================================================
# 3. STATIC FILES AND CORS
# =========================================================

app.mount(
    "/static",
    StaticFiles(directory=str(BASE_DIR / "static")),
    name="static"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =========================================================
# 4. REQUEST MODELS
# =========================================================

class AuthRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=10000)
    username: str
    session_id: str


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    username: str


class ScanChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=10000)
    username: str


# =========================================================
# 5. AI SYSTEM INSTRUCTIONS
# =========================================================

SYSTEM_INSTRUCTION = """
You are CyberSec AI, a concise cybersecurity and technology assistant.

Answer only what the user asks, directly and accurately.

Do not volunteer recommendations, suggested prompts, learning paths,
or next steps unless the user explicitly requests them.

Do not use markdown headings. Use plain paragraphs and bullet points.

Support legal and authorized learning.

Do not claim a URL is safe based only on heuristic checks.

Clearly distinguish observed scanner findings from general
possibilities and unknowns.
"""


# =========================================================
# 6. GROQ ERROR HANDLING
# =========================================================

def groq_error_message(error):
    message = str(error)

    print("Groq error:", message)

    if "429" in message or "rate_limit" in message.lower():
        return (
            "Groq API rate limit reached. "
            "Please wait before trying again."
        )

    if "401" in message or "authentication" in message.lower():
        return (
            "Groq API key is invalid. "
            "Check GROQ_API_KEY in your .env file."
        )

    if "403" in message or "permission" in message.lower():
        return (
            "Your Groq API key does not have permission "
            "to use this model."
        )

    if "404" in message or "model_not_found" in message.lower():
        return (
            "The selected Groq model is unavailable. "
            "Check GROQ_MODEL in your .env file."
        )

    if any(code in message for code in ("502", "503", "504")):
        return (
            "Groq is temporarily unavailable. "
            "Please try again shortly."
        )

    if "timeout" in message.lower() or "timed out" in message.lower():
        return "The AI request timed out. Please try again."

    return "The AI assistant is temporarily unavailable. Please try again."


# =========================================================
# 7. GROQ RESPONSE GENERATION
# =========================================================

def generate_groq_reply(
    contents,
    system_instruction=SYSTEM_INSTRUCTION,
    max_tokens=500
):
    messages = [
        {
            "role": "system",
            "content": system_instruction
        }
    ]

    for item in contents:
        role = item.get("role", "user")

        if role == "model":
            role = "assistant"

        parts = item.get("parts", [])

        text_parts = [
            part.get("text", "")
            for part in parts
            if isinstance(part, dict)
        ]

        content = "\n".join(text_parts).strip()

        if role not in ("user", "assistant") or not content:
            continue

        messages.append({
            "role": role,
            "content": content
        })

    client = get_groq_client()

    response = client.chat.completions.create(
        model=MODEL,
        messages=messages,
        temperature=0.3,
        max_tokens=max_tokens
    )

    answer = response.choices[0].message.content

    return answer or "I couldn't generate a response."


# =========================================================
# 8. AUTHENTICATION ENDPOINTS
# =========================================================

@app.post("/api/register")
async def register(req: AuthRequest):

    username = req.username.strip()
    password = req.password

    if not username:
        raise HTTPException(
            status_code=400,
            detail="Please enter a username."
        )

    if len(password) < 8 or not re.search(
        r'[!@#$%^&*(),.?" :{}|<>]',
        password
    ):
        raise HTTPException(
            status_code=400,
            detail=(
                "Password must be at least 8 characters long "
                "and contain at least one special character."
            )
        )

    with db_connect() as conn:
        try:
            conn.execute(
                """
                INSERT INTO users (username, password)
                VALUES (?, ?)
                """,
                (username, password)
            )

        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=400,
                detail="Username already exists."
            )

    return {
        "success": True,
        "message": "User registered successfully."
    }


@app.post("/api/login")
async def login(req: AuthRequest):

    username = req.username.strip()

    with db_connect() as conn:
        user = conn.execute(
            """
            SELECT username, password
            FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

    if not user or user["password"] != req.password:
        raise HTTPException(
            status_code=400,
            detail="Invalid username or password."
        )

    return {
        "success": True,
        "username": username
    }


# =========================================================
# 9. SCAN AND CHAT HISTORY
# =========================================================

@app.get("/api/history/{username}")
async def get_history(username: str):

    with db_connect() as conn:

        session_rows = conn.execute("""
            SELECT c.session_id, c.text
            FROM conversations c
            JOIN (
                SELECT session_id, MAX(id) AS last_id
                FROM conversations
                WHERE username = ? AND role = 'user'
                GROUP BY session_id
            ) latest
            ON latest.session_id = c.session_id
            AND latest.last_id = c.id
            WHERE c.username = ?
            ORDER BY c.id DESC
        """, (username, username)).fetchall()

        scan_rows = conn.execute("""
            SELECT id, url, risk_level, result_json, timestamp
            FROM scans
            WHERE username = ?
            ORDER BY id DESC
            LIMIT 30
        """, (username,)).fetchall()

    sessions = [
        {
            "session_id": row["session_id"],
            "title": row["text"]
        }
        for row in session_rows
    ]

    scans = []

    for row in scan_rows:

        try:
            result = json.loads(row["result_json"] or "{}")

        except json.JSONDecodeError:
            result = {
                "url": row["url"],
                "risk_level": row["risk_level"],
                "error": "Saved scan data is unreadable."
            }

        scans.append({
            "id": row["id"],
            "url": row["url"],
            "risk_level": row["risk_level"],
            "result": result,
            "timestamp": row["timestamp"]
        })

    return {
        "sessions": sessions,
        "scans": scans
    }


@app.get("/api/session/{username}/{session_id}")
async def get_session_messages(username: str, session_id: str):

    with db_connect() as conn:
        rows = conn.execute("""
            SELECT role, text
            FROM conversations
            WHERE username = ? AND session_id = ?
            ORDER BY id ASC
        """, (username, session_id)).fetchall()

    return {
        "messages": [
            {
                "role": row["role"],
                "text": row["text"]
            }
            for row in rows
        ]
    }


@app.get("/api/scans/{scan_id}/messages")
async def get_scan_messages(scan_id: int, username: str):

    with db_connect() as conn:

        scan = conn.execute(
            """
            SELECT id FROM scans
            WHERE id = ? AND username = ?
            """,
            (scan_id, username)
        ).fetchone()

        if not scan:
            raise HTTPException(
                status_code=404,
                detail="Scan not found."
            )

        rows = conn.execute(
            """
            SELECT role, text
            FROM conversations
            WHERE username = ? AND session_id = ?
            ORDER BY id ASC
            """,
            (username, f"scan_{scan_id}")
        ).fetchall()

    return {
        "messages": [
            {
                "role": row["role"],
                "text": row["text"]
            }
            for row in rows
        ]
    }


# =========================================================
# 10. HOME PAGE AND HEALTH
# =========================================================

@app.get("/")
async def home():
    return FileResponse(BASE_DIR / "static" / "index.html")


@app.get("/health")
async def health():
    return {
        "status": "online",
        "provider": "Groq",
        "model": MODEL
    }


# =========================================================
# 11. URL VALIDATION
# =========================================================

def validate_url(raw_url):
    """
    Validate and normalize the submitted URL.

    Only HTTP and HTTPS URLs are accepted.
    Embedded credentials are rejected.
    """

    raw_url = raw_url.strip()

    if not raw_url:
        raise ValueError("Please enter a URL.")

    if len(raw_url) > 2048:
        raise ValueError("The URL is too long to analyze.")

    if "://" not in raw_url:
        raw_url = "https://" + raw_url

    try:
        parsed = urlsplit(raw_url)
        hostname = parsed.hostname
        port = parsed.port

    except ValueError:
        raise ValueError("The URL contains an invalid hostname or port.")

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are accepted.")

    if not hostname:
        raise ValueError("Enter a valid website URL.")

    if parsed.username or parsed.password:
        raise ValueError(
            "URLs containing embedded username or password information are not accepted."
        )

    hostname = hostname.lower().rstrip(".")

    # Convert internationalized domains to their ASCII representation.
    try:
        hostname = hostname.encode("idna").decode("ascii")

    except UnicodeError:
        raise ValueError("The domain name is invalid.")

    if not hostname or len(hostname) > 253:
        raise ValueError("The domain name is invalid.")

    # Reject localhost-style destinations.
    if hostname in ("localhost", "localhost.localdomain"):
        raise ValueError(
            "Localhost destinations are not accepted by this scanner."
        )

    if port is not None and not (1 <= port <= 65535):
        raise ValueError("The port number is invalid.")

    normalized_url = raw_url

    return parsed, hostname, normalized_url


# =========================================================
# 12. DNS INFORMATION
# =========================================================

def get_domain_information(hostname):
    """
    Collect DNS information using dnspython.

    Returns resolved IP addresses and common DNS record types.
    """

    ip_addresses = []
    dns_records = {
        "A": [],
        "AAAA": [],
        "MX": [],
        "NS": [],
        "TXT": [],
        "PTR": []
    }

    dns_status = "completed"

    try:
        ipaddress.ip_address(hostname)

        ip_addresses = [hostname]

        return {
            "ip_addresses": ip_addresses,
            "dns_records": dns_records,
            "dns_status": "not_applicable",
            "message": "The destination is a direct IP address."
        }

    except ValueError:
        pass

    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT

    for record_type in ("A", "AAAA", "MX", "NS", "TXT"):

        try:
            answers = resolver.resolve(
                hostname,
                record_type,
                lifetime=DNS_TIMEOUT
            )

            for answer in answers:

                if record_type in ("A", "AAAA"):
                    value = str(answer)

                    if value not in ip_addresses:
                        ip_addresses.append(value)

                    dns_records[record_type].append(value)

                elif record_type == "MX":
                    dns_records["MX"].append({
                        "priority": answer.preference,
                        "mail_server": str(answer.exchange).rstrip(".")
                    })

                elif record_type == "NS":
                    dns_records["NS"].append(
                        str(answer.target).rstrip(".")
                    )

                elif record_type == "TXT":
                    value = "".join(
                        part.decode("utf-8", errors="replace")
                        if isinstance(part, bytes)
                        else str(part)
                        for part in answer.strings
                    )

                    dns_records["TXT"].append(value)

        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN
        ):
            continue

        except (
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout,
            dns.exception.Timeout
        ):
            dns_status = "partial"

        except Exception:
            dns_status = "partial"

    # Reverse DNS lookup for resolved IP addresses.
    for ip in ip_addresses:

        try:
            reverse_name = dns.reversename.from_address(ip)

            ptr_answers = resolver.resolve(
                reverse_name,
                "PTR",
                lifetime=DNS_TIMEOUT
            )

            for answer in ptr_answers:
                dns_records["PTR"].append(
                    str(answer).rstrip(".")
                )

        except Exception:
            continue

    if not ip_addresses:
        dns_status = "failed"

    return {
        "ip_addresses": ip_addresses,
        "dns_records": dns_records,
        "dns_status": dns_status,
        "message": (
            "DNS records retrieved."
            if dns_status == "completed"
            else "Some DNS records could not be retrieved."
        )
    }


# =========================================================
# 13. PUBLIC IP SAFETY CHECK
# =========================================================

def is_public_destination(ip_list):
    """
    Only allow network inspection when every resolved address
    is a globally routable public IP address.

    This helps prevent requests to internal services and private networks.
    """

    if not ip_list:
        return False

    try:
        for address in ip_list:
            ip_obj = ipaddress.ip_address(address)

            if not ip_obj.is_global:
                return False

        return True

    except ValueError:
        return False


# =========================================================
# 14. TLS / SSL CERTIFICATE INSPECTION
# =========================================================

def format_certificate_name(name_data):
    """Convert certificate subject or issuer into readable text."""

    if not name_data:
        return "Not available"

    values = []

    for group in name_data:
        for key, value in group:
            values.append(f"{key}={value}")

    return ", ".join(values) if values else "Not available"


def inspect_tls_certificate(hostname, ip_address, port=443):
    """
    Connect to the already-resolved public IP address.

    TLS SNI uses the original hostname, while the TCP connection
    is pinned to the resolved IP.
    """

    result = {
        "status": "unavailable",
        "hostname": hostname,
        "ip_address": ip_address,
        "port": port,
        "verified": False,
        "protocol": "Not available",
        "cipher": "Not available",
        "subject": "Not available",
        "issuer": "Not available",
        "valid_from": "Not available",
        "valid_until": "Not available",
        "days_remaining": None,
        "subject_alt_names": [],
        "message": "TLS information could not be retrieved."
    }

    connection_socket = None

    try:
        context = ssl.create_default_context()

        raw_socket = socket.create_connection(
            (ip_address, port),
            timeout=NETWORK_TIMEOUT
        )

        connection_socket = context.wrap_socket(
            raw_socket,
            server_hostname=hostname
        )

        certificate = connection_socket.getpeercert()

        if not certificate:
            result["message"] = (
                "The server did not provide a readable certificate."
            )
            return result

        result["status"] = "verified"
        result["verified"] = True

        result["protocol"] = (
            connection_socket.version() or "Unknown"
        )

        cipher_info = connection_socket.cipher()

        if cipher_info:
            result["cipher"] = (
                f"{cipher_info[0]} "
                f"({cipher_info[1]}, {cipher_info[2]})"
            )

        result["subject"] = format_certificate_name(
            certificate.get("subject")
        )

        result["issuer"] = format_certificate_name(
            certificate.get("issuer")
        )

        result["valid_from"] = certificate.get(
            "notBefore", "Not available"
        )

        result["valid_until"] = certificate.get(
            "notAfter", "Not available"
        )

        # Certificate expiration calculation.
        expiry_value = certificate.get("notAfter")

        if expiry_value:
            expiry_date = datetime.strptime(
                expiry_value,
                "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)

            now = datetime.now(timezone.utc)

            days_remaining = (
                expiry_date - now
            ).days

            result["days_remaining"] = days_remaining

            if days_remaining < 0:
                result["status"] = "expired"
                result["verified"] = False
                result["message"] = "The TLS certificate has expired."

            else:
                result["message"] = (
                    "TLS certificate verified successfully."
                )

        result["subject_alt_names"] = [
            value
            for key, value in certificate.get("subjectAltName", [])
            if key in ("DNS", "IP Address")
        ][:30]

        return result

    except ssl.SSLCertVerificationError as error:

        result["status"] = "verification_failed"
        result["message"] = (
            "TLS certificate verification failed: "
            + str(error)[:250]
        )

        return result

    except ssl.SSLError as error:

        result["status"] = "tls_error"
        result["message"] = (
            "TLS connection error: " + str(error)[:250]
        )

        return result

    except (socket.timeout, TimeoutError):

        result["status"] = "timeout"
        result["message"] = "TLS connection timed out."

        return result

    except OSError as error:

        result["status"] = "connection_failed"
        result["message"] = (
            "Could not establish a TLS connection: "
            + str(error)[:250]
        )

        return result

    finally:
        if connection_socket:
            try:
                connection_socket.close()
            except OSError:
                pass


# =========================================================
# 15. HTTP SERVER INFORMATION
# =========================================================

class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection pinned to a previously resolved IP."""

    def __init__(self, hostname, ip_address, port, timeout):
        super().__init__(
            hostname,
            port=port,
            timeout=timeout
        )

        self.target_ip = ip_address

    def connect(self):
        self.sock = socket.create_connection(
            (self.target_ip, self.port),
            self.timeout
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to an IP while preserving TLS SNI."""

    def __init__(
        self,
        hostname,
        ip_address,
        port,
        timeout,
        context
    ):
        super().__init__(
            hostname,
            port=port,
            timeout=timeout,
            context=context
        )

        self.target_ip = ip_address

    def connect(self):
        raw_socket = socket.create_connection(
            (self.target_ip, self.port),
            self.timeout
        )

        self.sock = self._context.wrap_socket(
            raw_socket,
            server_hostname=self.host
        )


def inspect_http_server(parsed, hostname, ip_address):
    """
    Retrieve basic HTTP response information.

    Uses HEAD to avoid downloading the webpage.
    Does not follow redirects.
    """

    scheme = parsed.scheme.lower()

    default_port = 443 if scheme == "https" else 80
    port = parsed.port or default_port

    result = {
        "status": "unavailable",
        "http_status_code": None,
        "http_status_message": "Not available",
        "server_header": "Not disclosed",
        "content_type": "Not available",
        "content_length": "Not available",
        "date": "Not available",
        "redirect_location": None,
        "powered_by": "Not disclosed",
        "via": "Not disclosed",
        "message": "Server information could not be retrieved."
    }

    connection = None

    try:
        if scheme == "https":

            context = ssl.create_default_context()

            connection = PinnedHTTPSConnection(
                hostname,
                ip_address,
                port,
                NETWORK_TIMEOUT,
                context
            )

        else:

            connection = PinnedHTTPConnection(
                hostname,
                ip_address,
                port,
                NETWORK_TIMEOUT
            )

        path = parsed.path or "/"

        if parsed.query:
            path += "?" + parsed.query

        # HEAD requests retrieve headers without downloading the page.
        connection.request(
            "HEAD",
            path,
            headers={
                "Host": parsed.netloc,
                "User-Agent": "CyberSecAI-URL-Analyzer/1.0",
                "Connection": "close"
            }
        )

        response = connection.getresponse()

        headers = {
            key.lower(): value
            for key, value in response.getheaders()
        }

        result.update({
            "status": "completed",
            "http_status_code": response.status,
            "http_status_message": response.reason or "Unknown",
            "server_header": headers.get(
                "server", "Not disclosed"
            ),
            "content_type": headers.get(
                "content-type", "Not available"
            ),
            "content_length": headers.get(
                "content-length", "Not available"
            ),
            "date": headers.get(
                "date", "Not available"
            ),
            "redirect_location": headers.get("location"),
            "powered_by": headers.get(
                "x-powered-by", "Not disclosed"
            ),
            "via": headers.get(
                "via", "Not disclosed"
            ),
            "message": "HTTP response headers retrieved."
        })

        return result

    except ssl.SSLError as error:

        result["message"] = (
            "TLS verification or connection error: "
            + str(error)[:200]
        )

        return result

    except (socket.timeout, TimeoutError):

        result["status"] = "timeout"
        result["message"] = "The HTTP connection timed out."

        return result

    except (OSError, http.client.HTTPException) as error:

        result["message"] = (
            "Could not retrieve server headers: "
            + str(error)[:200]
        )

        return result

    finally:
        if connection:
            try:
                connection.close()
            except Exception:
                pass


# =========================================================
# 16. VIRUSTOTAL INTEGRATION
# =========================================================

def get_virustotal_report(url):
    """
    Retrieve an existing VirusTotal URL report.

    If no report exists, submit the URL and check its analysis once.

    Pending analysis is not treated as a clean result.
    """

    if not VIRUSTOTAL_API_KEY:
        return {
            "status": "not_configured",
            "message": "VirusTotal API key is not configured.",
            "stats": None
        }

    headers = {
        "x-apikey": VIRUSTOTAL_API_KEY,
        "accept": "application/json"
    }

    try:
        url_id = base64.urlsafe_b64encode(
            url.encode("utf-8")
        ).decode("utf-8").rstrip("=")

        # First check for an existing report.
        report_response = requests.get(
            f"{VIRUSTOTAL_BASE_URL}/urls/{url_id}",
            headers=headers,
            timeout=20
        )

        if report_response.status_code == 200:

            report_data = report_response.json()

            attributes = (
                report_data.get("data", {}).get("attributes", {})
            )

            return {
                "status": "completed",
                "message": "Existing VirusTotal report retrieved.",
                "stats": attributes.get("last_analysis_stats"),
                "permalink": (
                    f"https://www.virustotal.com/gui/url/{url_id}"
                )
            }

        if report_response.status_code != 404:
            report_response.raise_for_status()

        # Submit URL if no existing report exists.
        submit_response = requests.post(
            f"{VIRUSTOTAL_BASE_URL}/urls",
            headers=headers,
            data={"url": url},
            timeout=20
        )

        submit_response.raise_for_status()

        submit_data = submit_response.json()

        analysis_id = (
            submit_data.get("data", {}).get("id")
        )

        if not analysis_id:
            return {
                "status": "pending",
                "message": (
                    "URL submitted, but no analysis ID was returned."
                ),
                "stats": None
            }

        # Check the analysis once.
        analysis_response = requests.get(
            f"{VIRUSTOTAL_BASE_URL}/analyses/{analysis_id}",
            headers=headers,
            timeout=20
        )

        analysis_response.raise_for_status()

        analysis_data = analysis_response.json()

        attributes = (
            analysis_data.get("data", {}).get("attributes", {})
        )

        analysis_status = attributes.get("status", "queued")

        if analysis_status != "completed":

            return {
                "status": "pending",
                "message": (
                    "VirusTotal is still analyzing this URL."
                ),
                "stats": None,
                "analysis_id": analysis_id,
                "permalink": (
                    f"https://www.virustotal.com/gui/url/{url_id}"
                )
            }

        return {
            "status": "completed",
            "message": "VirusTotal analysis completed.",
            "stats": attributes.get("stats"),
            "permalink": (
                f"https://www.virustotal.com/gui/url/{url_id}"
            )
        }

    except requests.exceptions.HTTPError as error:

        status_code = (
            error.response.status_code
            if error.response is not None
            else None
        )

        if status_code == 401:
            message = "VirusTotal API key is invalid."

        elif status_code == 403:
            message = "VirusTotal API access was denied."

        elif status_code == 429:
            message = "VirusTotal API rate limit reached."

        else:
            message = "VirusTotal returned an API error."

        print("VirusTotal HTTP error:", error)

        return {
            "status": "unavailable",
            "message": message,
            "stats": None
        }

    except requests.exceptions.Timeout:

        return {
            "status": "unavailable",
            "message": "VirusTotal request timed out.",
            "stats": None
        }

    except requests.exceptions.RequestException as error:

        print("VirusTotal connection error:", error)

        return {
            "status": "unavailable",
            "message": "Could not connect to VirusTotal.",
            "stats": None
        }

    except (ValueError, KeyError, TypeError) as error:

        print("VirusTotal response error:", error)

        return {
            "status": "unavailable",
            "message": "VirusTotal returned an unexpected response.",
            "stats": None
        }


# =========================================================
# 17. RISK SCORING
# =========================================================

def calculate_risk_score(local_score, vt_stats):
    """
    Calculate an estimated risk score using:
    - Local URL indicators
    - VirusTotal malicious detections
    - VirusTotal suspicious detections

    This is not a probability of compromise.
    """

    if not isinstance(vt_stats, dict):
        return min(100, local_score)

    try:
        malicious = int(vt_stats.get("malicious", 0) or 0)
        suspicious = int(vt_stats.get("suspicious", 0) or 0)

    except (ValueError, TypeError):
        return min(100, local_score)

    malicious = max(0, malicious)
    suspicious = max(0, suspicious)

    vt_score = 0

    if malicious > 0:
        # Even one malicious detection increases the score.
        vt_score = min(100, 50 + malicious * 5)

    if suspicious > 0:
        suspicious_score = min(100, 30 + suspicious * 5)
        vt_score = max(vt_score, suspicious_score)

    return min(100, max(local_score, vt_score))


def get_risk_level(score):

    if score >= 60:
        return "HIGH"

    elif score >= 30:
        return "MEDIUM"

    return "LOW"


# =========================================================
# 18. MAIN URL ANALYSIS ENGINE
# =========================================================

def analyze_url_locally(raw_url):

    try:
        parsed, hostname, normalized_url = validate_url(raw_url)

    except ValueError as error:
        return {
            "error": str(error)
        }

    findings = []
    local_score = 0

    def add_finding(severity, category, description, points):

        nonlocal local_score

        findings.append({
            "severity": severity,
            "category": category,
            "description": description,
            "points": points
        })

        local_score += points

    scheme = parsed.scheme.lower()

    # -----------------------------------------------------
    # A. IP ADDRESS / DNS ANALYSIS
    # -----------------------------------------------------

    try:
        ip_obj = ipaddress.ip_address(hostname)
        is_direct_ip = True

    except ValueError:
        ip_obj = None
        is_direct_ip = False

    if is_direct_ip:

        dns_result = {
            "ip_addresses": [hostname],
            "dns_records": {
                "A": [],
                "AAAA": [],
                "MX": [],
                "NS": [],
                "TXT": [],
                "PTR": []
            },
            "dns_status": "not_applicable",
            "message": "The URL uses a direct IP address."
        }

    else:
        dns_result = get_domain_information(hostname)

    ip_addresses = dns_result["ip_addresses"]

    # Direct IP indicator.
    if is_direct_ip:

        if ip_obj.is_global:

            add_finding(
                "HIGH",
                "IP-based destination",
                "The URL uses a direct public IP address instead of a normal domain.",
                20
            )

        else:

            add_finding(
                "HIGH",
                "Non-public IP address",
                "The URL points to a private or non-public IP address.",
                30
            )

    if not ip_addresses:

        add_finding(
            "MEDIUM",
            "DNS resolution failure",
            "The domain did not return a usable IP address during DNS lookup.",
            15
        )

    # -----------------------------------------------------
    # B. LOCAL URL INDICATORS
    # -----------------------------------------------------

    lower_host = hostname.lower()

    if scheme == "http":

        add_finding(
            "MEDIUM",
            "Unencrypted connection",
            "The URL uses HTTP instead of HTTPS. The connection is not protected by TLS.",
            10
        )

    shorteners = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "ow.ly"
    }

    if lower_host in shorteners:

        add_finding(
            "MEDIUM",
            "URL shortener",
            "This is a shortened URL. Its final destination is hidden.",
            10
        )

    if "xn--" in lower_host:

        add_finding(
            "HIGH",
            "Punycode domain",
            "The domain uses encoded international characters. Check carefully for lookalike domains.",
            20
        )

    local_score = min(local_score, 100)

    # -----------------------------------------------------
    # C. PUBLIC DESTINATION VALIDATION
    # -----------------------------------------------------

    public_destination = is_public_destination(ip_addresses)

    if not public_destination:

        add_finding(
            "HIGH",
            "Network inspection skipped",
            "The destination did not resolve exclusively to globally routable public IP addresses. External network inspection was skipped.",
            0
        )

    # -----------------------------------------------------
    # D. DNS AND SERVER INFORMATION
    # -----------------------------------------------------

    server_info = {
        "status": "skipped",
        "http_status_code": None,
        "http_status_message": "Not inspected",
        "server_header": "Not disclosed",
        "content_type": "Not available",
        "content_length": "Not available",
        "date": "Not available",
        "redirect_location": None,
        "powered_by": "Not disclosed",
        "via": "Not disclosed",
        "message": "Public network inspection was not performed."
    }

    tls_info = {
        "status": "not_applicable",
        "hostname": hostname,
        "ip_address": None,
        "port": 443,
        "verified": False,
        "protocol": "Not available",
        "cipher": "Not available",
        "subject": "Not available",
        "issuer": "Not available",
        "valid_from": "Not available",
        "valid_until": "Not available",
        "days_remaining": None,
        "subject_alt_names": [],
        "message": (
            "TLS inspection was not performed."
        )
    }

    if public_destination:

        selected_ip = ip_addresses[0]

        server_info = inspect_http_server(
            parsed,
            hostname,
            selected_ip
        )

        if scheme == "https":

            tls_port = parsed.port or 443

            tls_info = inspect_tls_certificate(
                hostname,
                selected_ip,
                tls_port
            )

            if tls_info["status"] == "expired":

                add_finding(
                    "HIGH",
                    "Expired TLS certificate",
                    "The server's TLS certificate has expired.",
                    25
                )

            elif tls_info["status"] == "verification_failed":

                add_finding(
                    "HIGH",
                    "TLS certificate verification failed",
                    tls_info["message"],
                    20
                )

            elif tls_info["status"] in (
                "tls_error",
                "connection_failed"
            ):

                add_finding(
                    "MEDIUM",
                    "TLS inspection issue",
                    tls_info["message"],
                    10
                )

        else:

            tls_info = {
                "status": "not_applicable",
                "hostname": hostname,
                "ip_address": selected_ip,
                "port": None,
                "verified": False,
                "protocol": "HTTP",
                "cipher": "Not applicable",
                "subject": "Not applicable",
                "issuer": "Not applicable",
                "valid_from": "Not applicable",
                "valid_until": "Not applicable",
                "days_remaining": None,
                "subject_alt_names": [],
                "message": (
                    "This URL uses HTTP, so no TLS certificate "
                    "was inspected."
                )
            }

    local_score = min(local_score, 100)

    # -----------------------------------------------------
    # E. VIRUSTOTAL ANALYSIS
    # -----------------------------------------------------

    if public_destination:

        vt_result = get_virustotal_report(normalized_url)

    else:

        vt_result = {
            "status": "skipped",
            "message": (
                "VirusTotal lookup skipped because the destination "
                "did not resolve exclusively to public IP addresses."
            ),
            "stats": None
        }

    vt_stats = vt_result.get("stats")
    vt_status = vt_result.get("status", "unavailable")

    vt_summary = None

    # -----------------------------------------------------
    # F. PROCESS VIRUSTOTAL RESULTS
    # -----------------------------------------------------

    if vt_status == "completed" and isinstance(vt_stats, dict):

        def safe_count(key):

            try:
                return max(0, int(vt_stats.get(key, 0) or 0))

            except (ValueError, TypeError):
                return 0

        malicious = safe_count("malicious")
        suspicious = safe_count("suspicious")
        harmless = safe_count("harmless")
        undetected = safe_count("undetected")
        timeout_count = safe_count("timeout")

        if malicious > 0:

            findings.append({
                "severity": "HIGH",
                "category": "VirusTotal malicious detections",
                "description": (
                    f"{malicious} security engine(s) flagged "
                    "this URL as malicious."
                ),
                "points": None
            })

        if suspicious > 0:

            findings.append({
                "severity": "MEDIUM",
                "category": "VirusTotal suspicious detections",
                "description": (
                    f"{suspicious} security engine(s) flagged "
                    "this URL as suspicious."
                ),
                "points": None
            })

        risk_score = calculate_risk_score(
            local_score,
            vt_stats
        )

        vt_summary = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout_count,
            "total_engines": (
                malicious
                + suspicious
                + harmless
                + undetected
                + timeout_count
            )
        }

    else:

        risk_score = local_score

    risk_score = min(100, max(0, int(risk_score)))

    # -----------------------------------------------------
    # G. FINAL RISK LEVEL
    # -----------------------------------------------------

    risk_level = get_risk_level(risk_score)

    if risk_level == "HIGH":

        recommendation = (
            "High-risk indicators were identified. Avoid opening "
            "this URL or entering credentials until its reputation "
            "and destination have been independently verified."
        )

    elif risk_level == "MEDIUM":

        recommendation = (
            "Some warning indicators were identified. Review the "
            "findings and website information before interacting "
            "with this destination."
        )

    else:

        recommendation = (
            "No major warning patterns were detected by the "
            "available checks. This does not prove that the "
            "website is safe."
        )

    if vt_status != "completed":

        recommendation += (
            " VirusTotal reputation could not be confirmed "
            "for this scan."
        )

    # -----------------------------------------------------
    # H. SCAN COMPLETENESS
    # -----------------------------------------------------

    assessment_status = (
        "completed"
        if vt_status == "completed"
        else "partial"
    )

    return {
        "success": True,

        "url": normalized_url,
        "domain": hostname,
        "hostname": hostname,

        "ip_addresses": ip_addresses,

        "server_name": server_info.get(
            "server_header", "Not disclosed"
        ),

        "protocol": scheme.upper(),

        "risk_score": risk_score,
        "risk_level": risk_level,
        "local_risk_score": local_score,

        "findings": findings,
        "total_findings": len(findings),

        "recommendation": recommendation,

        "dns": dns_result,

        "server_info": server_info,

        "tls": tls_info,

        "virustotal": {
            "status": vt_status,
            "message": vt_result.get("message"),
            "stats": vt_summary,
            "report_url": vt_result.get("permalink"),
            "analysis_id": vt_result.get("analysis_id")
        },

        "assessment_status": assessment_status,

        "privacy_notice": (
            "When VirusTotal analysis is enabled, the submitted URL "
            "may be shared with VirusTotal and its security partners. "
            "Avoid submitting URLs containing private access tokens "
            "or confidential query parameters."
        ),

        "limitations": (
            "The risk score is an estimate based on local URL indicators, "
            "available DNS and TLS information, HTTP response headers, "
            "and VirusTotal detections when available. A lack of detections "
            "does not guarantee safety. Server headers may be hidden or "
            "modified. This scanner does not perform a complete malware, "
            "vulnerability, or website-content assessment. Network "
            "inspection is limited to publicly routable destinations."
        )
    }


# =========================================================
# 19. URL ANALYSIS ENDPOINT
# =========================================================

@app.post("/analyze-url")
async def analyze_url(request: URLRequest):

    result = await asyncio.to_thread(
        analyze_url_locally,
        request.url
    )

    if "error" in result:
        return result

    try:

        with db_connect() as conn:

            cursor = conn.execute(
                """
                INSERT INTO scans
                (username, url, risk_score, risk_level, result_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    request.username,
                    result["url"],
                    result["risk_score"],
                    result["risk_level"],
                    json.dumps(result)
                )
            )

            scan_id = cursor.lastrowid

    except Exception as error:

        print("Scan DB save error:", error)

        raise HTTPException(
            status_code=500,
            detail="Scan completed but could not be saved."
        )

    return {
        **result,
        "scan_id": scan_id
    }


# =========================================================
# 20. ECHO - SCAN-SPECIFIC AI ASSISTANT
# =========================================================

@app.post("/api/scans/{scan_id}/chat")
async def chat_for_scan(
    scan_id: int,
    request: ScanChatRequest
):

    message = request.message.strip()

    if not message:
        raise HTTPException(
            status_code=400,
            detail="Please enter a message."
        )

    session_id = f"scan_{scan_id}"

    with db_connect() as conn:

        scan = conn.execute(
            """
            SELECT url, result_json
            FROM scans
            WHERE id = ? AND username = ?
            """,
            (scan_id, request.username)
        ).fetchone()

        if not scan:
            raise HTTPException(
                status_code=404,
                detail="This scan was not found for your account."
            )

        history_rows = conn.execute(
            """
            SELECT role, text
            FROM conversations
            WHERE username = ? AND session_id = ?
            ORDER BY id DESC
            LIMIT 12
            """,
            (request.username, session_id)
        ).fetchall()[::-1]

    try:

        scan_result = json.loads(
            scan["result_json"] or "{}"
        )

    except json.JSONDecodeError:

        raise HTTPException(
            status_code=500,
            detail="The saved scan report could not be read."
        )

    scan_instruction = SYSTEM_INSTRUCTION + """

You are ECHO, the dedicated assistant for ONE specific URL scan.

Be quick, clear, practical, and supportive, like a cybersecurity learning companion.

Keep every answer tied to this URL and these results.

Do not mix findings from other scans.

Do not invent tests that were not performed.

Explain technical terms simply when asked.

Do not volunteer recommendations or next steps unless the user explicitly asks.

This is heuristic URL inspection, not a complete vulnerability or malware assessment.

SCAN REPORT (JSON):
""" + json.dumps(
        scan_result,
        ensure_ascii=False,
        separators=(",", ":")
    )

    contents = []

    for row in history_rows:

        role = (
            "model"
            if row["role"] in ("ai", "assistant")
            else "user"
        )

        contents.append({
            "role": role,
            "parts": [
                {"text": row["text"]}
            ]
        })

    contents.append({
        "role": "user",
        "parts": [
            {"text": message}
        ]
    })

    try:

        answer = await asyncio.to_thread(
            generate_groq_reply,
            contents,
            scan_instruction,
            500
        )

    except Exception as error:

        raise HTTPException(
            status_code=503,
            detail=groq_error_message(error)
        )

    with db_connect() as conn:

        conn.execute(
            """
            INSERT INTO conversations
            (username, session_id, role, text)
            VALUES (?, ?, 'user', ?)
            """,
            (
                request.username,
                session_id,
                message
            )
        )

        conn.execute(
            """
            INSERT INTO conversations
            (username, session_id, role, text)
            VALUES (?, ?, 'ai', ?)
            """,
            (
                request.username,
                session_id,
                answer
            )
        )

    return {
        "reply": answer,
        "scan_id": scan_id
    }


# =========================================================
# 21. GENERAL CHAT
# =========================================================

@app.post("/chat")
async def chat(request: ChatRequest):

    message = request.message.strip()
    username = request.username
    session_id = request.session_id

    if not message:
        return {
            "reply": "Please enter a message."
        }

    with db_connect() as conn:

        rows = conn.execute(
            """
            SELECT role, text
            FROM conversations
            WHERE username = ? AND session_id = ?
            ORDER BY id ASC
            """,
            (username, session_id)
        ).fetchall()

    contents = []

    for row in rows:

        role = (
            "model"
            if row["role"] in ("ai", "assistant")
            else "user"
        )

        contents.append({
            "role": role,
            "parts": [
                {"text": row["text"]}
            ]
        })

    contents.append({
        "role": "user",
        "parts": [
            {"text": message}
        ]
    })

    try:

        answer = await asyncio.to_thread(
            generate_groq_reply,
            contents[-12:],
            SYSTEM_INSTRUCTION,
            500
        )

    except Exception as error:

        return {
            "reply": groq_error_message(error)
        }

    with db_connect() as conn:

        conn.execute(
            """
            INSERT INTO conversations
            (username, session_id, role, text)
            VALUES (?, ?, 'user', ?)
            """,
            (username, session_id, message)
        )

        conn.execute(
            """
            INSERT INTO conversations
            (username, session_id, role, text)
            VALUES (?, ?, 'ai', ?)
            """,
            (username, session_id, answer)
        )

    return {
        "reply": answer
    }


# =========================================================
# 22. RUN SERVER
# =========================================================

if __name__ == "__main__":

    import uvicorn

    host = "127.0.0.1"
    port = 8000

    for candidate in range(8000, 8011):

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            try:
                sock.bind((host, candidate))
                port = candidate
                break

            except OSError:
                continue

    else:

        raise RuntimeError(
            "Ports 8000-8010 are busy. "
            "Close an old server and try again."
        )

    print(
        f"\nCyberSec AI is starting: http://{host}:{port}"
    )

    print("Press CTRL+C to stop the server.\n")

    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info"
    )
