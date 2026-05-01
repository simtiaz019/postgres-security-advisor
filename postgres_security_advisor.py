#!/usr/bin/env python3
import argparse
import json
import re
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from html import escape, unescape
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.request

import psycopg2


SYSTEM_SCHEMAS = ("pg_catalog", "information_schema", "pg_toast")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
RISKY_EXTENSIONS = {
    "adminpack": (
        "high",
        "Provides server administration functions that are frequently unnecessary in application databases.",
    ),
    "dblink": (
        "medium",
        "Allows ad-hoc outbound connections that can bypass application-level access controls.",
    ),
    "file_fdw": (
        "high",
        "Can expose server-side files to SQL users when misused.",
    ),
    "plperlu": (
        "high",
        "Untrusted Perl can execute operating system level actions from SQL.",
    ),
    "plpythonu": (
        "high",
        "Untrusted Python can execute operating system level actions from SQL.",
    ),
    "plpython3u": (
        "high",
        "Untrusted Python can execute operating system level actions from SQL.",
    ),
    "postgres_fdw": (
        "medium",
        "Introduces cross-database trust paths that should be tightly controlled.",
    ),
}
DEFAULT_ROLE_RISK = {
    "pg_execute_server_program": (
        "critical",
        "Allows launching server-side programs from SQL, which is close to shell access on the database host.",
    ),
    "pg_read_server_files": (
        "high",
        "Allows reading files from the database host filesystem.",
    ),
    "pg_write_server_files": (
        "high",
        "Allows writing files on the database host filesystem.",
    ),
    "pg_read_all_data": (
        "medium",
        "Grants blanket read access across application data.",
    ),
    "pg_write_all_data": (
        "high",
        "Grants blanket write access across application data.",
    ),
    "pg_monitor": (
        "low",
        "Broad monitoring access may expose internal metadata and operational details.",
    ),
    "pg_signal_backend": (
        "medium",
        "Allows terminating or cancelling other sessions.",
    ),
}
DEFAULT_APP_SETTINGS = {
    "postgresql_security_base": "https://www.postgresql.org/support/security",
    "postgresql_versioning_url": "https://www.postgresql.org/support/versioning/",
    "http_user_agent": "pbftl-postgres-security-advisor/1.0",
}


@dataclass
class Finding:
    check_id: str
    severity: str
    category: str
    title: str
    issue: str
    solves: str
    evidence: List[str]
    patch: str


@dataclass
class VulnerabilityAdvisory:
    cve: str
    title: str
    description: str
    component: str
    cvss_score: Optional[float]
    affected_major: str
    fixed_in: str
    fix_published: str
    current_version: str
    latest_minor: Optional[str]
    mitigation_plan: str
    exposure_notes: List[str]
    cve_url: str
    docs_url: str


def parse_args():
    parser = argparse.ArgumentParser(
        description="Audit a PostgreSQL database for common security weaknesses and generate an HTML report."
    )
    parser.add_argument(
        "--config",
        default=str(Path(__file__).resolve().parent / "security_advisor_config.json"),
    )
    parser.add_argument("--database-key")
    parser.add_argument("--dsn")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--dbname")
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--output-dir")
    parser.add_argument("--connect-timeout", type=int, default=10)
    return parser.parse_args()


def quote_ident(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def fetch_all(conn, query: str, params: Optional[Sequence] = None) -> List[Dict]:
    with conn.cursor() as cur:
        cur.execute(query, params)
        columns = [desc[0] for desc in cur.description]
        return [dict(zip(columns, row)) for row in cur.fetchall()]


def fetch_one(conn, query: str, params: Optional[Sequence] = None) -> Optional[Dict]:
    rows = fetch_all(conn, query, params)
    return rows[0] if rows else None


def fetch_value(conn, query: str, params: Optional[Sequence] = None):
    row = fetch_one(conn, query, params)
    if not row:
        return None
    return next(iter(row.values()))


def get_setting(conn, name: str) -> Optional[str]:
    return fetch_value(conn, "select setting from pg_settings where name = %s", (name,))


def load_full_config(config_path: Path) -> Dict:
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    payload.setdefault("settings", {})
    payload.setdefault("databases", {})
    return payload


def load_config_entry(config_data: Dict, config_path: Path, database_key: Optional[str]) -> Tuple[str, Dict]:
    databases = config_data.get("databases", {})
    if not databases:
        raise ValueError(f"No databases found in {config_path}")
    if database_key:
        if database_key not in databases:
            raise ValueError(f"Database key '{database_key}' not found in {config_path}")
        return database_key, databases[database_key]
    if len(databases) == 1:
        key = next(iter(databases))
        return key, databases[key]
    raise ValueError(f"{config_path} contains multiple databases. Use --database-key to choose one.")


def load_runtime_settings(config_data: Dict) -> Dict:
    settings = dict(DEFAULT_APP_SETTINGS)
    settings.update(config_data.get("settings", {}))
    return settings


def build_connection_kwargs(args) -> Tuple[Dict, str]:
    if args.dsn:
        return {
            "dsn": args.dsn,
            "connect_timeout": args.connect_timeout,
            "application_name": "postgres-security-advisor",
        }, "dsn"

    source_label = "cli"
    values = {
        "host": args.host,
        "port": args.port,
        "dbname": args.dbname,
        "user": args.user,
        "password": args.password,
    }
    if not all(values.values()):
        config_path = Path(args.config)
        config_data = load_full_config(config_path)
        config_key, config_entry = load_config_entry(config_data, config_path, args.database_key)
        source_label = f"config:{config_key}"
        values = {
            "host": config_entry.get("host"),
            "port": config_entry.get("port"),
            "dbname": config_entry.get("database") or config_entry.get("dbname"),
            "user": config_entry.get("username") or config_entry.get("user"),
            "password": config_entry.get("password"),
        }
        for field in ("host", "port", "dbname", "user", "password"):
            override_value = getattr(args, field)
            if override_value is not None:
                values[field] = override_value

    missing = [key for key, value in values.items() if value in (None, "")]
    if missing:
        raise ValueError(f"Missing connection values: {', '.join(missing)}")
    values["connect_timeout"] = args.connect_timeout
    values["application_name"] = "postgres-security-advisor"
    return values, source_label


def create_report_dir(output_dir: Optional[str]) -> Path:
    if output_dir:
        report_dir = Path(output_dir)
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_dir = Path(__file__).resolve().parent / "reports" / f"security_advisor_{timestamp}"
    report_dir.mkdir(parents=True, exist_ok=True)
    return report_dir


def build_context(conn, source_label: str) -> Dict:
    return {
        "report_generated_at": datetime.now().isoformat(timespec="seconds"),
        "connection_source": source_label,
        "database": fetch_value(conn, "select current_database()"),
        "current_user": fetch_value(conn, "select current_user"),
        "server_version": fetch_value(conn, "show server_version"),
        "server_version_num": fetch_value(conn, "show server_version_num"),
        "password_encryption": get_setting(conn, "password_encryption"),
        "ssl": get_setting(conn, "ssl"),
        "ssl_min_protocol_version": get_setting(conn, "ssl_min_protocol_version"),
        "shared_preload_libraries": get_setting(conn, "shared_preload_libraries") or "",
        "log_connections": get_setting(conn, "log_connections"),
        "log_disconnections": get_setting(conn, "log_disconnections"),
        "log_line_prefix": get_setting(conn, "log_line_prefix"),
        "data_directory": get_setting(conn, "data_directory"),
        "hba_file": get_setting(conn, "hba_file"),
    }


def normalize_version_text(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    match = re.search(r"\b(\d+)\.(\d+)\b", str(value))
    if match:
        return f"{int(match.group(1))}.{int(match.group(2))}"
    match = re.search(r"\b(\d+)\b", str(value))
    if match:
        return f"{int(match.group(1))}.0"
    return None


def version_tuple(version_text: Optional[str]) -> Optional[Tuple[int, int]]:
    normalized = normalize_version_text(version_text)
    if not normalized:
        return None
    major_text, minor_text = normalized.split(".")
    return int(major_text), int(minor_text)


def current_major_version(context: Dict) -> Optional[int]:
    version_num = context.get("server_version_num")
    if version_num is not None:
        try:
            version_num = int(version_num)
            return version_num // 10000
        except (TypeError, ValueError):
            pass
    current_version = version_tuple(context.get("server_version"))
    return current_version[0] if current_version else None


def current_minor_version(context: Dict) -> Optional[str]:
    version_num = context.get("server_version_num")
    if version_num is not None:
        try:
            version_num = int(version_num)
            major = version_num // 10000
            minor = version_num % 10000
            return f"{major}.{minor}"
        except (TypeError, ValueError):
            pass
    return normalize_version_text(context.get("server_version"))


def fetch_url_text(url: str, user_agent: str, timeout: int = 15) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        charset = response.headers.get_content_charset() or "utf-8"
        return response.read().decode(charset, errors="replace")


def strip_tags(value: str) -> str:
    no_scripts = re.sub(r"<(script|style)\b.*?</\1>", " ", value, flags=re.S | re.I)
    no_tags = re.sub(r"<[^>]+>", " ", no_scripts)
    return re.sub(r"\s+", " ", unescape(no_tags)).strip()


def html_to_text_lines(value: str) -> List[str]:
    normalized = re.sub(r"<(script|style)\b.*?</\1>", " ", value, flags=re.S | re.I)
    normalized = re.sub(r"</(h1|h2|h3|h4|p|tr|td|th|li|ul|ol|div|section|table|thead|tbody|br)>", "\n", normalized, flags=re.I)
    normalized = re.sub(r"<[^>]+>", " ", normalized)
    normalized = unescape(normalized)
    normalized = re.sub(r"[ \t\r\f\v]+", " ", normalized)
    normalized = re.sub(r"\n\s*", "\n", normalized)
    normalized = re.sub(r"\n{2,}", "\n", normalized)
    return [line.strip() for line in normalized.splitlines() if line.strip()]


def absolute_url(url: str) -> str:
    if url.startswith("http://") or url.startswith("https://"):
        return url
    return f"https://www.postgresql.org{url}"


def parse_latest_minor(versioning_html: str, major: int) -> Optional[str]:
    pattern = re.compile(
        rf"<tr[^>]*>\s*<t[dh][^>]*>\s*{major}\s*</t[dh]>\s*<t[dh][^>]*>\s*(?:<a[^>]*>)?\s*([0-9]+\.[0-9]+)",
        re.I | re.S,
    )
    match = pattern.search(versioning_html)
    if match:
        return normalize_version_text(match.group(1))
    return None


def parse_cve_links(security_html: str) -> List[str]:
    found = re.findall(r'href="(/support/security/(CVE-\d{4}-\d+)/?)"', security_html, flags=re.I)
    urls = []
    seen = set()
    for href, _cve in found:
        full_url = absolute_url(href.rstrip("/") + "/")
        if full_url not in seen:
            seen.add(full_url)
            urls.append(full_url)
    return urls


def parse_cve_detail_page(html: str, major: int) -> Optional[Dict]:
    lines = html_to_text_lines(html)
    if not lines:
        return None
    text = "\n".join(lines)

    cve = next((line for line in lines if re.fullmatch(r"CVE-\d{4}-\d+", line)), None)
    if not cve:
        cve_match = re.search(r"\b(CVE-\d{4}-\d+)\b", text)
        cve = cve_match.group(1) if cve_match else None
    if not cve:
        return None

    try:
        cve_index = lines.index(cve)
    except ValueError:
        cve_index = -1
    title = lines[cve_index + 1] if cve_index >= 0 and cve_index + 1 < len(lines) else None
    if not title:
        title_match = re.search(r"<h3[^>]*>\s*(.*?)\s*</h3>", html, flags=re.I | re.S)
        title = strip_tags(title_match.group(1)) if title_match else None
    if not title:
        return None

    description_lines = []
    if cve_index >= 0:
        for line in lines[cve_index + 2 :]:
            if line in {"Version Information", "CVSS 3.0", "Reporting Security Vulnerabilities"}:
                break
            description_lines.append(line)
    description = " ".join(description_lines).strip()
    if not description:
        desc_match = re.search(r"</h3>\s*<p>(.*?)</p>", html, flags=re.I | re.S)
        description = strip_tags(desc_match.group(1)) if desc_match else ""

    row_match = re.search(
        rf"(?m)^{major}\s+([0-9]+\.[0-9]+)\s+([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})$",
        text,
    )
    if not row_match:
        return None

    fixed_in = normalize_version_text(row_match.group(1))
    published = row_match.group(2)
    docs_url = f"https://www.postgresql.org/docs/release/{fixed_in}/"

    score = None
    score_match = re.search(r"Overall Score\s+([0-9]+(?:\.[0-9]+)?)", text)
    if score_match:
        try:
            score = float(score_match.group(1))
        except ValueError:
            score = None

    component_match = re.search(r"Component\s+(.+?)\s+Vector", text, flags=re.S)
    component = component_match.group(1).strip() if component_match else "unknown"

    return {
        "cve": cve,
        "title": title,
        "description": description,
        "fixed_in": fixed_in,
        "fix_published": published,
        "docs_url": docs_url,
        "component": component,
        "cvss_score": score,
    }


def extension_exposure_notes(conn, title: str) -> List[str]:
    notes = []
    extension_hits = []
    title_lower = title.lower()
    for extension_name in ("pgcrypto", "intarray"):
        if extension_name in title_lower:
            is_installed = fetch_value(
                conn,
                "select exists (select 1 from pg_extension where extname = %s)",
                (extension_name,),
            )
            extension_hits.append((extension_name, bool(is_installed)))
    for extension_name, is_installed in extension_hits:
        if is_installed:
            notes.append(f"Extension '{extension_name}' is installed in this database.")
        else:
            notes.append(
                f"Extension '{extension_name}' is not installed in this database; direct exposure is lower unless it is installed in another database on the same server."
            )
    return notes


def build_mitigation_plan(current_version: str, fixed_in: str, latest_minor: Optional[str], component: str) -> str:
    component_lower = component.lower()
    if component_lower == "client":
        plan = f"Upgrade PostgreSQL client binaries and libraries from {current_version} to {fixed_in} or newer."
        if latest_minor and version_tuple(latest_minor) and version_tuple(fixed_in):
            if version_tuple(latest_minor) >= version_tuple(fixed_in):
                plan += f" Current official branch minor is {latest_minor}, so standardize on {latest_minor} if possible."
        plan += " Pay special attention to pg_dump, pg_restore, pg_dumpall, libpq, and any application hosts that ship PostgreSQL client packages."
        return plan
    if component_lower == "contrib module":
        plan = f"Upgrade PostgreSQL from {current_version} to {fixed_in} or newer and review whether the affected contrib module is installed."
        if latest_minor and version_tuple(latest_minor) and version_tuple(fixed_in):
            if version_tuple(latest_minor) >= version_tuple(fixed_in):
                plan += f" Current official branch minor is {latest_minor}, so upgrading straight to {latest_minor} is the safer target."
        return plan
    plan = f"Upgrade PostgreSQL from {current_version} to {fixed_in} or newer."
    if latest_minor and version_tuple(latest_minor) and version_tuple(fixed_in):
        if version_tuple(latest_minor) >= version_tuple(fixed_in):
            plan += f" Current official branch minor is {latest_minor}, so upgrade directly to {latest_minor} to pick up all later fixes."
    return plan


def fetch_official_vulnerabilities(conn, context: Dict, app_settings: Dict) -> Tuple[List[VulnerabilityAdvisory], List[Dict]]:
    major = current_major_version(context)
    current_version = current_minor_version(context)
    if major is None or current_version is None:
        return [], [{"check": "official_vulnerabilities", "error": "Could not determine PostgreSQL major/minor version from the server."}]

    skipped = []
    advisories: List[VulnerabilityAdvisory] = []
    security_base = app_settings["postgresql_security_base"].rstrip("/")
    versioning_url = app_settings["postgresql_versioning_url"]
    user_agent = app_settings["http_user_agent"]
    try:
        security_html = fetch_url_text(f"{security_base}/{major}/", user_agent=user_agent)
        versioning_html = fetch_url_text(versioning_url, user_agent=user_agent)
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return [], [{"check": "official_vulnerabilities", "error": f"Web fetch failed: {exc}"}]

    latest_minor = parse_latest_minor(versioning_html, major)
    current_tuple = version_tuple(current_version)
    for cve_url in parse_cve_links(security_html):
        try:
            detail = parse_cve_detail_page(fetch_url_text(cve_url, user_agent=user_agent), major)
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            skipped.append({"check": cve_url, "error": f"Web fetch failed: {exc}"})
            continue
        if not detail:
            skipped.append({"check": cve_url, "error": "Could not parse CVE detail page."})
            continue

        fixed_tuple = version_tuple(detail["fixed_in"])
        if not fixed_tuple or not current_tuple or current_tuple >= fixed_tuple:
            continue

        exposure_notes = []
        if detail["component"].lower() == "client":
            exposure_notes.append(
                "This issue affects PostgreSQL client software. The server version alone cannot prove whether every backup host or application host is using the vulnerable client build."
            )
        if detail["component"].lower() == "contrib module":
            exposure_notes.extend(extension_exposure_notes(conn, detail["title"]))
        if not exposure_notes:
            exposure_notes.append("This issue applies to the PostgreSQL branch version detected from the database server.")

        advisories.append(
            VulnerabilityAdvisory(
                cve=detail["cve"],
                title=detail["title"],
                description=detail["description"],
                component=detail["component"],
                cvss_score=detail["cvss_score"],
                affected_major=str(major),
                fixed_in=detail["fixed_in"],
                fix_published=detail["fix_published"],
                current_version=current_version,
                latest_minor=latest_minor,
                mitigation_plan=build_mitigation_plan(current_version, detail["fixed_in"], latest_minor, detail["component"]),
                exposure_notes=exposure_notes,
                cve_url=cve_url,
                docs_url=detail["docs_url"],
            )
        )

    advisories.sort(key=lambda item: ((item.cvss_score is None), -(item.cvss_score or 0), item.cve))
    return advisories, skipped


def superuser_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select rolname, rolcanlogin, rolcreatedb, rolcreaterole, rolreplication
        from pg_roles
        where rolsuper
        order by rolcanlogin desc, rolname
        """,
    )
    login_superusers = [row for row in rows if row["rolcanlogin"]]
    extra_logins = [row for row in login_superusers if row["rolname"] != "postgres"]
    if not extra_logins and len(login_superusers) <= 1:
        return []

    patch_lines = [
        f"ALTER ROLE {quote_ident(row['rolname'])} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;"
        for row in extra_logins
    ]
    if not patch_lines:
        patch_lines.append("-- Keep only tightly controlled administrator accounts as SUPERUSER.")
    return [
        Finding(
            check_id="superuser_accounts",
            severity="high",
            category="privileges",
            title="Multiple login-enabled superuser accounts detected",
            issue="Login roles with SUPERUSER bypass nearly all database access controls and magnify credential compromise impact.",
            solves="Reducing superuser exposure limits lateral movement and lowers the blast radius of stolen credentials.",
            evidence=[
                f"{row['rolname']} (createdb={row['rolcreatedb']}, createrole={row['rolcreaterole']}, replication={row['rolreplication']})"
                for row in login_superusers
            ],
            patch="\n".join(patch_lines),
        )
    ]


def password_encryption_check(conn, context: Dict) -> List[Finding]:
    setting = (context.get("password_encryption") or "").lower()
    if setting == "scram-sha-256":
        return []
    return [
        Finding(
            check_id="password_encryption",
            severity="high",
            category="authentication",
            title="Passwords are not configured to use SCRAM-SHA-256",
            issue=f"Current password_encryption is '{context.get('password_encryption')}', which is weaker than PostgreSQL's recommended SCRAM verifier for new or rotated passwords.",
            solves="Using SCRAM-SHA-256 hardens stored password verifiers and removes dependence on legacy MD5 password hashes.",
            evidence=[f"password_encryption = {context.get('password_encryption')}"],
            patch=(
                "ALTER SYSTEM SET password_encryption = 'scram-sha-256';\n"
                "SELECT pg_reload_conf();\n"
                "-- After changing the setting, rotate existing role passwords so they are re-hashed with SCRAM."
            ),
        )
    ]


def ssl_check(conn, context: Dict) -> List[Finding]:
    findings = []
    ssl_setting = (context.get("ssl") or "").lower()
    min_protocol = (context.get("ssl_min_protocol_version") or "").strip()

    if ssl_setting != "on":
        findings.append(
            Finding(
                check_id="ssl_disabled",
                severity="critical",
                category="transport",
                title="SSL is disabled for PostgreSQL connections",
                issue="Connections can be exposed to interception or credential theft when transport encryption is disabled.",
                solves="Enabling SSL protects credentials and query traffic from passive network monitoring and man-in-the-middle attacks.",
                evidence=[f"ssl = {context.get('ssl')}"],
                patch=(
                    "ALTER SYSTEM SET ssl = 'on';\n"
                    "-- Configure ssl_cert_file, ssl_key_file and trusted CA files as required by your environment.\n"
                    "-- Restart PostgreSQL after certificate deployment."
                ),
            )
        )

    if min_protocol and min_protocol in {"TLSv1", "TLSv1.1"}:
        findings.append(
            Finding(
                check_id="weak_tls_min_protocol",
                severity="medium",
                category="transport",
                title="Minimum TLS protocol version is too old",
                issue=f"ssl_min_protocol_version is set to '{min_protocol}', which permits deprecated TLS protocol versions.",
                solves="Raising the minimum TLS version prevents downgrade to weaker protocol versions with known security issues.",
                evidence=[f"ssl_min_protocol_version = {min_protocol}"],
                patch="ALTER SYSTEM SET ssl_min_protocol_version = 'TLSv1.2';\nSELECT pg_reload_conf();",
            )
        )

    return findings


def hba_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select
            line_number,
            type,
            coalesce(array_to_string(database, ', '), 'all') as database_list,
            coalesce(array_to_string(user_name, ', '), 'all') as user_list,
            coalesce(address, 'local') as address,
            coalesce(auth_method, 'unknown') as auth_method,
            coalesce(error, '') as error
        from pg_hba_file_rules
        order by line_number
        """,
    )
    findings = []
    invalid_entries = [row for row in rows if row["error"]]
    trust_entries = [row for row in rows if row["auth_method"] == "trust"]
    password_entries = [row for row in rows if row["auth_method"] == "password"]
    md5_entries = [row for row in rows if row["auth_method"] == "md5"]
    hostnossl_entries = [
        row for row in rows if row["type"] == "hostnossl" and row["auth_method"] not in {"reject", "unknown"}
    ]

    def entry_to_text(row: Dict) -> str:
        return (
            f"line {row['line_number']}: type={row['type']}, db={row['database_list']}, "
            f"users={row['user_list']}, address={row['address']}, auth={row['auth_method']}"
        )

    if invalid_entries:
        findings.append(
            Finding(
                check_id="hba_invalid_entries",
                severity="high",
                category="authentication",
                title="pg_hba.conf contains invalid rules",
                issue="Invalid host-based authentication rules can create silent gaps or unexpected access behavior.",
                solves="Cleaning up invalid HBA rules ensures the intended authentication policy is actually enforced.",
                evidence=[f"line {row['line_number']}: {row['error']}" for row in invalid_entries],
                patch="Review and correct the invalid lines in pg_hba.conf, then run SELECT pg_reload_conf();",
            )
        )

    if trust_entries:
        findings.append(
            Finding(
                check_id="hba_trust",
                severity="critical",
                category="authentication",
                title="Trust authentication is enabled in pg_hba.conf",
                issue="trust allows connections without password verification and is unsafe outside tightly isolated local administration cases.",
                solves="Replacing trust with SCRAM-backed authentication restores identity verification for database logins.",
                evidence=[entry_to_text(row) for row in trust_entries],
                patch=(
                    "Replace trust rules with hostssl + scram-sha-256 where possible.\n"
                    "Example: hostssl all all 10.0.0.0/8 scram-sha-256\n"
                    "SELECT pg_reload_conf();"
                ),
            )
        )

    if password_entries:
        findings.append(
            Finding(
                check_id="hba_password",
                severity="high",
                category="authentication",
                title="Plain password authentication is present in pg_hba.conf",
                issue="The 'password' auth method sends the password without SCRAM or MD5 challenge protection.",
                solves="Switching to SCRAM challenge-response avoids exposing raw passwords during authentication.",
                evidence=[entry_to_text(row) for row in password_entries],
                patch="Replace 'password' with 'scram-sha-256' in pg_hba.conf and reload PostgreSQL.",
            )
        )

    if md5_entries:
        findings.append(
            Finding(
                check_id="hba_md5",
                severity="medium",
                category="authentication",
                title="Legacy MD5 authentication is still allowed",
                issue="MD5 authentication is weaker than SCRAM-SHA-256 and should be phased out.",
                solves="Upgrading HBA rules to SCRAM prevents continued use of legacy password authentication.",
                evidence=[entry_to_text(row) for row in md5_entries],
                patch="Replace 'md5' with 'scram-sha-256' in pg_hba.conf after confirming all login roles use SCRAM verifiers.",
            )
        )

    if hostnossl_entries:
        findings.append(
            Finding(
                check_id="hba_hostnossl",
                severity="high",
                category="transport",
                title="Non-SSL host access is allowed",
                issue="hostnossl rules allow clients to bypass encrypted transport even if SSL is enabled on the server.",
                solves="Replacing hostnossl with hostssl forces encrypted transport for remote connections.",
                evidence=[entry_to_text(row) for row in hostnossl_entries],
                patch="Replace 'hostnossl' entries with 'hostssl' where remote access is required, then reload PostgreSQL.",
            )
        )

    return findings


def public_schema_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select
            n.nspname as schema_name,
            string_agg(distinct acl.privilege_type, ', ' order by acl.privilege_type) as privileges
        from pg_namespace n
        cross join lateral aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) acl
        where acl.grantee = 0
          and n.nspname not in ('pg_catalog', 'information_schema', 'pg_toast')
          and n.nspname not like 'pg_temp_%'
          and n.nspname not like 'pg_toast_temp_%'
        group by n.nspname
        order by n.nspname
        """,
    )
    risky_rows = []
    for row in rows:
        privileges = {item.strip().upper() for item in row["privileges"].split(",")}
        if "CREATE" in privileges:
            risky_rows.append(row)
    if not risky_rows:
        return []

    return [
        Finding(
            check_id="public_schema_create",
            severity="high",
            category="privileges",
            title="PUBLIC can create objects in one or more schemas",
            issue="CREATE on shared schemas lets any login role place objects that may later be executed or resolved by privileged users.",
            solves="Removing CREATE from PUBLIC blocks object planting and search_path based privilege escalation paths.",
            evidence=[f"{row['schema_name']}: PUBLIC privileges = {row['privileges']}" for row in risky_rows],
            patch="\n".join(
                f"REVOKE CREATE ON SCHEMA {quote_ident(row['schema_name'])} FROM PUBLIC;" for row in risky_rows
            ),
        )
    ]


def public_table_grants_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select
            table_schema,
            table_name,
            string_agg(privilege_type, ', ' order by privilege_type) as privileges
        from information_schema.role_table_grants
        where grantee = 'PUBLIC'
          and table_schema not in ('pg_catalog', 'information_schema')
        group by table_schema, table_name
        order by table_schema, table_name
        """,
    )
    if not rows:
        return []

    patch_lines = [
        f"REVOKE ALL ON TABLE {quote_ident(row['table_schema'])}.{quote_ident(row['table_name'])} FROM PUBLIC;"
        for row in rows[:20]
    ]
    if len(rows) > 20:
        patch_lines.append("-- Additional PUBLIC table grants exist; review the report and revoke them in batches.")

    evidence = [
        f"{row['table_schema']}.{row['table_name']}: PUBLIC privileges = {row['privileges']}" for row in rows[:30]
    ]
    if len(rows) > 30:
        evidence.append(f"... plus {len(rows) - 30} more table grant(s)")

    return [
        Finding(
            check_id="public_table_grants",
            severity="high",
            category="privileges",
            title="PUBLIC has direct table privileges",
            issue="Table privileges granted to PUBLIC expose application data to every login role in the cluster.",
            solves="Revoking PUBLIC table privileges reduces unintended data access and enforces role-specific authorization.",
            evidence=evidence,
            patch="\n".join(patch_lines),
        )
    ]


def public_database_create_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select acl.privilege_type
        from pg_database d
        cross join lateral aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) acl
        where d.datname = current_database()
          and acl.grantee = 0
          and acl.privilege_type = 'CREATE'
        """,
    )
    if not rows:
        return []
    return [
        Finding(
            check_id="public_database_create",
            severity="high",
            category="privileges",
            title="PUBLIC can create schemas in the current database",
            issue="Database-level CREATE granted to PUBLIC allows any login role to create new schemas, which weakens separation of duties.",
            solves="Revoking CREATE from PUBLIC prevents untrusted roles from adding new executable namespaces.",
            evidence=[f"Database {context['database']} grants CREATE to PUBLIC"],
            patch=f"REVOKE CREATE ON DATABASE {quote_ident(context['database'])} FROM PUBLIC;",
        )
    ]


def default_role_membership_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select granted.rolname as granted_role, member.rolname as member_name
        from pg_auth_members m
        join pg_roles granted on granted.oid = m.roleid
        join pg_roles member on member.oid = m.member
        where granted.rolname = any(%s)
        order by granted.rolname, member.rolname
        """,
        (list(DEFAULT_ROLE_RISK.keys()),),
    )
    if not rows:
        return []

    severity = min(rows, key=lambda row: SEVERITY_ORDER[DEFAULT_ROLE_RISK[row["granted_role"]][0]])
    severity_value = DEFAULT_ROLE_RISK[severity["granted_role"]][0]
    return [
        Finding(
            check_id="default_role_memberships",
            severity=severity_value,
            category="privileges",
            title="Sensitive built-in PostgreSQL roles are granted to login roles",
            issue="Some PostgreSQL predefined roles grant broad data access or server-level capabilities and should be assigned sparingly.",
            solves="Reviewing and revoking broad predefined role memberships restores least-privilege access.",
            evidence=[
                f"{row['member_name']} -> {row['granted_role']}: {DEFAULT_ROLE_RISK[row['granted_role']][1]}" for row in rows
            ],
            patch="\n".join(
                f"REVOKE {quote_ident(row['granted_role'])} FROM {quote_ident(row['member_name'])};" for row in rows
            ),
        )
    ]


def risky_extensions_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select n.nspname as schema_name, e.extname, e.extversion
        from pg_extension e
        join pg_namespace n on n.oid = e.extnamespace
        where e.extname = any(%s)
        order by e.extname, n.nspname
        """,
        (list(RISKY_EXTENSIONS.keys()),),
    )
    if not rows:
        return []

    severity = min(rows, key=lambda row: SEVERITY_ORDER[RISKY_EXTENSIONS[row["extname"]][0]])
    severity_value = RISKY_EXTENSIONS[severity["extname"]][0]
    patch_lines = []
    for row in rows[:5]:
        patch_lines.append("-- Drop only after confirming dependency impact.")
        patch_lines.append(f"DROP EXTENSION IF EXISTS {quote_ident(row['extname'])} CASCADE;")
    return [
        Finding(
            check_id="risky_extensions",
            severity=severity_value,
            category="surface_area",
            title="Risky extensions are installed",
            issue="Some installed extensions expand database capabilities in ways that can increase the attack surface or bypass normal controls.",
            solves="Removing unused high-risk extensions reduces exposed functionality and narrows privileged execution paths.",
            evidence=[
                f"{row['schema_name']}.{row['extname']} {row['extversion']}: {RISKY_EXTENSIONS[row['extname']][1]}" for row in rows
            ],
            patch="\n".join(patch_lines),
        )
    ]


def security_definer_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select
            n.nspname as schema_name,
            p.proname as function_name,
            pg_get_function_identity_arguments(p.oid) as identity_arguments,
            pg_get_userbyid(p.proowner) as owner_name
        from pg_proc p
        join pg_namespace n on n.oid = p.pronamespace
        where p.prosecdef
          and n.nspname not in ('pg_catalog', 'information_schema')
          and n.nspname not like 'pg_temp_%'
          and not exists (
              select 1
              from unnest(coalesce(p.proconfig, '{}'::text[])) as cfg
              where cfg like 'search_path=%'
          )
        order by n.nspname, p.proname
        """,
    )
    if not rows:
        return []

    patch_lines = []
    for row in rows[:15]:
        signature = (
            f"{quote_ident(row['schema_name'])}.{quote_ident(row['function_name'])}"
            f"({row['identity_arguments']})"
        )
        patch_lines.append(
            f"ALTER FUNCTION {signature} SET search_path = pg_catalog, {quote_ident(row['schema_name'])};"
        )
    if len(rows) > 15:
        patch_lines.append("-- Additional SECURITY DEFINER functions need the same review.")

    evidence = [
        f"{row['schema_name']}.{row['function_name']}({row['identity_arguments']}) owned by {row['owner_name']}"
        for row in rows[:25]
    ]
    if len(rows) > 25:
        evidence.append(f"... plus {len(rows) - 25} more function(s)")

    return [
        Finding(
            check_id="security_definer_search_path",
            severity="high",
            category="code_execution",
            title="SECURITY DEFINER functions do not pin a safe search_path",
            issue="SECURITY DEFINER functions that rely on an uncontrolled search_path can execute attacker-supplied objects with the function owner's privileges.",
            solves="Setting an explicit trusted search_path prevents function hijacking through object shadowing.",
            evidence=evidence,
            patch="\n".join(patch_lines),
        )
    ]


def audit_controls_check(conn, context: Dict) -> List[Finding]:
    findings = []
    preload_libs = [item.strip() for item in context.get("shared_preload_libraries", "").split(",") if item.strip()]
    installed_pgaudit = fetch_value(conn, "select exists (select 1 from pg_extension where extname = 'pgaudit')")
    log_connections = (context.get("log_connections") or "").lower()
    log_disconnections = (context.get("log_disconnections") or "").lower()

    if "pgaudit" not in preload_libs or not installed_pgaudit:
        updated_libs = preload_libs[:]
        if "pgaudit" not in updated_libs:
            updated_libs.append("pgaudit")
        findings.append(
            Finding(
                check_id="audit_extension",
                severity="medium",
                category="audit",
                title="pgaudit is not fully enabled",
                issue="Without pgaudit, privileged changes and statement-level auditing are harder to trace consistently.",
                solves="Enabling pgaudit improves visibility into sensitive SQL activity and supports forensic review.",
                evidence=[
                    f"shared_preload_libraries = {context.get('shared_preload_libraries') or '(empty)'}",
                    f"pgaudit extension installed = {installed_pgaudit}",
                ],
                patch=(
                    f"ALTER SYSTEM SET shared_preload_libraries = '{','.join(updated_libs)}';\n"
                    "-- Restart PostgreSQL after changing shared_preload_libraries.\n"
                    "CREATE EXTENSION IF NOT EXISTS pgaudit;"
                ),
            )
        )

    if log_connections != "on" or log_disconnections != "on":
        findings.append(
            Finding(
                check_id="connection_audit",
                severity="low",
                category="audit",
                title="Connection-level audit logging is incomplete",
                issue="Connection and disconnection events are useful for tracing account usage and incident timelines.",
                solves="Turning on connection lifecycle logs improves accountability and helps reconstruct suspicious access patterns.",
                evidence=[
                    f"log_connections = {context.get('log_connections')}",
                    f"log_disconnections = {context.get('log_disconnections')}",
                    f"log_line_prefix = {context.get('log_line_prefix')}",
                ],
                patch=(
                    "ALTER SYSTEM SET log_connections = 'on';\n"
                    "ALTER SYSTEM SET log_disconnections = 'on';\n"
                    "SELECT pg_reload_conf();"
                ),
            )
        )
    return findings


def replication_role_check(conn, context: Dict) -> List[Finding]:
    rows = fetch_all(
        conn,
        """
        select rolname
        from pg_roles
        where rolreplication
          and rolcanlogin
        order by rolname
        """,
    )
    if not rows:
        return []
    return [
        Finding(
            check_id="replication_roles",
            severity="medium",
            category="privileges",
            title="Login-enabled replication roles exist",
            issue="Replication roles can access WAL streaming and should remain tightly restricted to dedicated infrastructure identities.",
            solves="Reducing or isolating replication roles limits exposure of replication channels and backup data flows.",
            evidence=[row["rolname"] for row in rows],
            patch="\n".join(f"ALTER ROLE {quote_ident(row['rolname'])} NOREPLICATION;" for row in rows)
            + "\n-- If replication is required, keep a dedicated role and restrict its pg_hba.conf source addresses.",
        )
    ]


CHECKS: List[Tuple[str, Callable]] = [
    ("superuser_accounts", superuser_check),
    ("password_encryption", password_encryption_check),
    ("ssl", ssl_check),
    ("pg_hba", hba_check),
    ("public_schema", public_schema_check),
    ("public_table_grants", public_table_grants_check),
    ("public_database_create", public_database_create_check),
    ("default_role_memberships", default_role_membership_check),
    ("risky_extensions", risky_extensions_check),
    ("security_definer", security_definer_check),
    ("audit_controls", audit_controls_check),
    ("replication_roles", replication_role_check),
]


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda item: (SEVERITY_ORDER[item.severity], item.title))


def render_html(
    context: Dict,
    findings: List[Finding],
    advisories: List[VulnerabilityAdvisory],
    passed_checks: List[str],
    skipped_checks: List[Dict],
) -> str:
    counts = Counter(finding.severity for finding in findings)
    major_advisories = [item for item in advisories if (item.cvss_score or 0) >= 7.0]
    summary_cards = []
    for severity in ("critical", "high", "medium", "low"):
        summary_cards.append(
            f"""
            <div class="summary-card {severity}">
                <div class="summary-label">{severity.title()}</div>
                <div class="summary-value">{counts.get(severity, 0)}</div>
            </div>
            """
        )
    summary_cards.append(
        f"""
        <div class="summary-card low">
            <div class="summary-label">Major CVEs</div>
            <div class="summary-value">{len(major_advisories)}</div>
        </div>
        """
    )

    finding_cards = []
    for finding in findings:
        evidence_items = "".join(f"<li>{escape(item)}</li>" for item in finding.evidence)
        finding_cards.append(
            f"""
            <section class="finding-card">
                <div class="finding-header">
                    <span class="badge {escape(finding.severity)}">{escape(finding.severity.upper())}</span>
                    <div>
                        <h3>{escape(finding.title)}</h3>
                        <p class="meta">{escape(finding.category)} | {escape(finding.check_id)}</p>
                    </div>
                </div>
                <p><strong>Issue:</strong> {escape(finding.issue)}</p>
                <p><strong>Patch Benefit:</strong> {escape(finding.solves)}</p>
                <div class="block">
                    <h4>Evidence</h4>
                    <ul>{evidence_items}</ul>
                </div>
                <div class="block">
                    <h4>Recommended Patch</h4>
                    <pre>{escape(finding.patch)}</pre>
                </div>
            </section>
            """
        )

    passed_items = "".join(f"<li>{escape(name)}</li>" for name in passed_checks)
    skipped_rows = "".join(
        f"<tr><td>{escape(item['check'])}</td><td>{escape(item['error'])}</td></tr>" for item in skipped_checks
    )
    advisory_cards = []
    for advisory in advisories:
        notes = "".join(f"<li>{escape(note)}</li>" for note in advisory.exposure_notes)
        score = "n/a" if advisory.cvss_score is None else f"{advisory.cvss_score:.1f}"
        advisory_cards.append(
            f"""
            <section class="finding-card">
                <div class="finding-header">
                    <span class="badge {'high' if (advisory.cvss_score or 0) >= 7.0 else 'medium'}">{escape(advisory.cve)}</span>
                    <div>
                        <h3>{escape(advisory.title)}</h3>
                        <p class="meta">Component: {escape(advisory.component)} | CVSS: {escape(score)} | Affects: {escape(advisory.current_version)} | Fixed in: {escape(advisory.fixed_in)}</p>
                    </div>
                </div>
                <p>{escape(advisory.description)}</p>
                <div class="block">
                    <h4>Version Impact</h4>
                    <ul>
                        <li>Detected database version: {escape(advisory.current_version)}</li>
                        <li>Affected branch: PostgreSQL {escape(advisory.affected_major)} until {escape(advisory.fixed_in)}</li>
                        <li>Fix published: {escape(advisory.fix_published)}</li>
                        <li>Latest official branch minor: {escape(advisory.latest_minor or 'unknown')}</li>
                    </ul>
                </div>
                <div class="block">
                    <h4>Mitigation Plan</h4>
                    <p>{escape(advisory.mitigation_plan)}</p>
                    <ul>{notes}</ul>
                </div>
                <div class="block">
                    <h4>Official Links</h4>
                    <ul>
                        <li><a href="{escape(advisory.cve_url)}" target="_blank" rel="noreferrer">{escape(advisory.cve_url)}</a></li>
                        <li><a href="{escape(advisory.docs_url)}" target="_blank" rel="noreferrer">{escape(advisory.docs_url)}</a></li>
                    </ul>
                </div>
            </section>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>PostgreSQL Security Advisor Report</title>
    <style>
        :root {{
            --bg: #f5f7fb;
            --panel: #ffffff;
            --text: #132238;
            --muted: #58708a;
            --border: #d8e1eb;
            --critical: #8f1f1f;
            --high: #b44a12;
            --medium: #a27600;
            --low: #21618c;
        }}
        * {{ box-sizing: border-box; }}
        body {{
            margin: 0;
            font-family: "Segoe UI", Tahoma, sans-serif;
            background: linear-gradient(180deg, #eef4fa 0%, var(--bg) 35%, #eef2f7 100%);
            color: var(--text);
        }}
        .container {{ width: min(1200px, calc(100% - 32px)); margin: 24px auto 48px; }}
        .hero {{
            background: radial-gradient(circle at top right, #e2f0fb, #ffffff 55%);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 28px;
            box-shadow: 0 18px 45px rgba(19, 34, 56, 0.08);
        }}
        h1, h2, h3, h4 {{ margin-top: 0; }}
        .hero-grid, .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
            gap: 12px;
            margin-top: 18px;
        }}
        .hero-card, .summary-card, .panel, .finding-card {{
            background: var(--panel);
            border: 1px solid var(--border);
            border-radius: 16px;
        }}
        .hero-card, .summary-card, .panel, .finding-card {{ padding: 16px; }}
        .meta, .summary-label, .label {{ color: var(--muted); font-size: 0.92rem; }}
        .value {{ font-size: 1.05rem; font-weight: 600; margin-top: 6px; word-break: break-word; }}
        .summary-value {{ font-size: 2rem; font-weight: 700; margin-top: 10px; }}
        .summary-card.critical {{ border-left: 8px solid var(--critical); }}
        .summary-card.high {{ border-left: 8px solid var(--high); }}
        .summary-card.medium {{ border-left: 8px solid var(--medium); }}
        .summary-card.low {{ border-left: 8px solid var(--low); }}
        .section {{ margin-top: 24px; }}
        .finding-list {{ display: grid; gap: 18px; }}
        .finding-card {{ box-shadow: 0 10px 28px rgba(19, 34, 56, 0.06); }}
        .finding-header {{ display: flex; gap: 14px; align-items: flex-start; margin-bottom: 12px; }}
        .badge {{
            display: inline-block;
            min-width: 96px;
            text-align: center;
            font-size: 0.82rem;
            font-weight: 700;
            letter-spacing: 0.04em;
            padding: 8px 10px;
            border-radius: 999px;
            color: #fff;
        }}
        .badge.critical {{ background: var(--critical); }}
        .badge.high {{ background: var(--high); }}
        .badge.medium {{ background: var(--medium); }}
        .badge.low {{ background: var(--low); }}
        .block {{
            background: #f8fbfe;
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 14px 16px;
            margin-top: 14px;
        }}
        ul {{ margin: 8px 0 0 20px; padding: 0; }}
        pre {{
            white-space: pre-wrap;
            word-break: break-word;
            background: #0e1f30;
            color: #f1f6fb;
            padding: 14px;
            border-radius: 12px;
            overflow-x: auto;
            margin: 8px 0 0;
        }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{
            text-align: left;
            padding: 10px 12px;
            border-bottom: 1px solid var(--border);
            vertical-align: top;
        }}
        @media (max-width: 720px) {{
            .container {{ width: min(100% - 20px, 1200px); margin-top: 12px; }}
            .hero {{ padding: 20px; }}
            .finding-header {{ flex-direction: column; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <section class="hero">
            <h1>PostgreSQL Security Advisor Report</h1>
            <p>This report highlights practical security gaps found in the target database and recommends the patch or configuration change that addresses each issue.</p>
            <div class="hero-grid">
                <div class="hero-card"><div class="label">Database</div><div class="value">{escape(str(context.get('database')))}</div></div>
                <div class="hero-card"><div class="label">Current User</div><div class="value">{escape(str(context.get('current_user')))}</div></div>
                <div class="hero-card"><div class="label">Server Version</div><div class="value">{escape(str(context.get('server_version')))}</div></div>
                <div class="hero-card"><div class="label">Generated At</div><div class="value">{escape(str(context.get('report_generated_at')))}</div></div>
                <div class="hero-card"><div class="label">Connection Source</div><div class="value">{escape(str(context.get('connection_source')))}</div></div>
                <div class="hero-card"><div class="label">HBA File</div><div class="value">{escape(str(context.get('hba_file')))}</div></div>
            </div>
        </section>

        <section class="section">
            <h2>Severity Summary</h2>
            <div class="summary-grid">
                {''.join(summary_cards)}
            </div>
        </section>

        <section class="section">
            <h2>Findings</h2>
            <div class="finding-list">
                {''.join(finding_cards) if finding_cards else '<div class="panel"><p>No findings were produced by the checks that ran successfully.</p></div>'}
            </div>
        </section>

        <section class="section">
            <h2>Official PostgreSQL Vulnerabilities For The Detected Version</h2>
            <div class="finding-list">
                {''.join(advisory_cards) if advisory_cards else '<div class="panel"><p>No currently published PostgreSQL branch vulnerabilities were matched to the detected version, or the online check was unavailable.</p></div>'}
            </div>
        </section>

        <section class="section">
            <div class="panel">
                <h2>Checks Without Findings</h2>
                <ul>{passed_items or '<li>None</li>'}</ul>
            </div>
        </section>

        <section class="section">
            <div class="panel">
                <h2>Skipped Checks</h2>
                <table>
                    <thead>
                        <tr><th>Check</th><th>Reason</th></tr>
                    </thead>
                    <tbody>
                        {skipped_rows or '<tr><td colspan="2">None</td></tr>'}
                    </tbody>
                </table>
            </div>
        </section>
    </div>
</body>
</html>
"""


def write_outputs(
    report_dir: Path,
    context: Dict,
    findings: List[Finding],
    advisories: List[VulnerabilityAdvisory],
    passed_checks: List[str],
    skipped_checks: List[Dict],
):
    html_path = report_dir / "postgres_security_advisor_report.html"
    json_path = report_dir / "postgres_security_advisor_report.json"
    html_path.write_text(render_html(context, findings, advisories, passed_checks, skipped_checks), encoding="utf-8")
    json_path.write_text(
        json.dumps(
            {
                "context": context,
                "findings": [asdict(finding) for finding in findings],
                "official_vulnerabilities": [asdict(advisory) for advisory in advisories],
                "passed_checks": passed_checks,
                "skipped_checks": skipped_checks,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return html_path, json_path


def main():
    args = parse_args()
    config_path = Path(args.config)
    config_data = load_full_config(config_path)
    app_settings = load_runtime_settings(config_data)
    conn_kwargs, source_label = build_connection_kwargs(args)
    findings: List[Finding] = []
    advisories: List[VulnerabilityAdvisory] = []
    passed_checks: List[str] = []
    skipped_checks: List[Dict] = []

    with psycopg2.connect(**conn_kwargs) as conn:
        conn.autocommit = True
        context = build_context(conn, source_label)
        for check_name, check_func in CHECKS:
            try:
                check_findings = check_func(conn, context)
            except Exception as exc:
                skipped_checks.append({"check": check_name, "error": str(exc)})
                continue
            if check_findings:
                findings.extend(check_findings)
            else:
                passed_checks.append(check_name)
        advisories, advisory_skips = fetch_official_vulnerabilities(conn, context, app_settings)
        skipped_checks.extend(advisory_skips)

    findings = sort_findings(findings)
    report_dir = create_report_dir(args.output_dir)
    html_path, json_path = write_outputs(report_dir, context, findings, advisories, passed_checks, skipped_checks)
    print(f"Security advisor report written to: {html_path}")
    print(f"Machine-readable JSON written to: {json_path}")
    print(
        f"Findings: {len(findings)} | Official vulnerabilities: {len(advisories)} | "
        f"Passed checks: {len(passed_checks)} | Skipped checks: {len(skipped_checks)}"
    )


if __name__ == "__main__":
    main()
