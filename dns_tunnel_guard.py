"""
DNS-Tunnel-Guard — Steps 1–5:
PostgreSQL Setup, Feature Extraction, Threshold Detection, Safe DB Inserts & Live DNS Capture
"""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import math
import os
import sys
import time
import psycopg2
from psycopg2.extras import RealDictCursor, execute_batch

from anomaly_detector import analyze_records

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None


REQUIRED_COLUMNS = [
    "query_id",
    "timestamp",
    "client_ip",
    "query_domain",
    "record_type",
    "subdomain_length",
    "shannon_entropy",
    "is_suspicious",
]

DNS_RECORD_TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}


# ---------------------------------------------------------------------------
# Step 1: PostgreSQL Connection & Schema Verification
# ---------------------------------------------------------------------------

def load_db_config() -> dict:
    """Load PostgreSQL connection settings from .env (if available) and environment variables."""
    if load_dotenv is not None:
        load_dotenv()

    return {
        "host": os.getenv("DB_HOST", "localhost"),
        "port": int(os.getenv("DB_PORT", "5432")),
        "dbname": os.getenv("DB_NAME", "dns_guard"),
        "user": os.getenv("DB_USER", "postgres"),
        "password": os.getenv("DB_PASSWORD", ""),
    }


def get_db_connection():
    """Open and return a connection to the PostgreSQL database."""
    config = load_db_config()
    return psycopg2.connect(**config)


def ensure_dns_queries_table(conn) -> list[tuple[str, str]]:
    """Create the dns_queries table if missing and verify all required columns exist."""
    with conn:
        with conn.cursor() as cur:
            # 1. Create the table if it does not exist yet
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS dns_queries (
                    query_id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    timestamp        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    client_ip        INET NOT NULL,
                    query_domain     TEXT NOT NULL CHECK (char_length(trim(query_domain)) > 0),
                    record_type      VARCHAR(16) NOT NULL CHECK (char_length(trim(record_type)) > 0),
                    subdomain_length INTEGER NOT NULL CHECK (subdomain_length >= 0),
                    shannon_entropy  DOUBLE PRECISION NOT NULL CHECK (shannon_entropy >= 0.0 AND shannon_entropy <= 8.0),
                    is_suspicious    BOOLEAN NOT NULL DEFAULT FALSE
                );
                """
            )

            # 2. Check existing columns in case the table was created by an older schema
            cur.execute(
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'dns_queries';
                """
            )
            existing_columns = {row[0] for row in cur.fetchall()}

            # Rename legacy query_timestamp column -> timestamp if needed
            if "query_timestamp" in existing_columns and "timestamp" not in existing_columns:
                cur.execute("ALTER TABLE dns_queries RENAME COLUMN query_timestamp TO timestamp;")

            # Add is_suspicious column if missing
            if "is_suspicious" not in existing_columns:
                cur.execute(
                    "ALTER TABLE dns_queries ADD COLUMN is_suspicious BOOLEAN NOT NULL DEFAULT FALSE;"
                )

            # Add dynamic anomaly metadata columns if missing
            cur.execute(
                "ALTER TABLE dns_queries ADD COLUMN IF NOT EXISTS anomaly_score DOUBLE PRECISION NOT NULL DEFAULT 0.0;"
            )
            cur.execute(
                "ALTER TABLE dns_queries ADD COLUMN IF NOT EXISTS detection_reasons TEXT NOT NULL DEFAULT '[]';"
            )

            # 3. Fetch final column list to verify everything matches
            cur.execute(
                """
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'dns_queries'
                ORDER BY ordinal_position;
                """
            )
            columns = cur.fetchall()

    found_names = {col_name for col_name, _ in columns}
    missing = [col for col in REQUIRED_COLUMNS if col not in found_names]
    if missing:
        raise RuntimeError(f"dns_queries is missing required columns: {', '.join(missing)}")

    return columns


# ---------------------------------------------------------------------------
# Step 2: Subdomain Extraction & Shannon Entropy
# ---------------------------------------------------------------------------

def extract_subdomain(query_domain: str) -> tuple[str, int]:
    """Extract the subdomain portion from a domain name and return (subdomain, subdomain_length)."""
    cleaned = query_domain.strip().rstrip(".")
    if not cleaned:
        return "", 0

    labels = [label for label in cleaned.split(".") if label]
    # A bare domain (e.g. "example.com") or single label has no subdomain
    if len(labels) <= 2:
        return "", 0

    subdomain = ".".join(labels[:-2])
    return subdomain, len(subdomain)


def calculate_shannon_entropy(text: str) -> float:
    """Calculate base-2 Shannon entropy (in bits) for a string. Returns 0.0 for empty input."""
    if not text:
        return 0.0

    length = len(text)
    counts = Counter(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())

    # Avoid negative zero (-0.0) when all characters are identical (e.g. "www")
    if abs(entropy) < 1e-12:
        return 0.0
    return round(entropy, 4)


# ---------------------------------------------------------------------------
# Step 3: Dynamic Behavioral & Statistical Anomaly Detection
# ---------------------------------------------------------------------------

def evaluate_all_logged_queries(conn) -> tuple[dict[int, dict], dict]:
    """
    Dynamically evaluate all logged records in dns_queries using behavioral and
    statistical anomaly detection (no hardcoded entropy or length thresholds),
    updating PostgreSQL whenever a record's classification or score changes.
    """
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            """
            SELECT
                query_id,
                timestamp,
                host(client_ip) AS client_ip,
                query_domain,
                record_type,
                subdomain_length,
                shannon_entropy,
                is_suspicious,
                anomaly_score,
                detection_reasons
            FROM dns_queries
            ORDER BY query_id ASC;
            """
        )
        rows = [dict(r) for r in cur.fetchall()]

    analysis = analyze_records(rows)
    results_by_id: dict[int, dict] = {}
    updates: list[tuple] = []

    for row, res in zip(rows, analysis["results"]):
        qid = row["query_id"]
        new_flag = bool(res["is_suspicious"])
        new_score = float(res["anomaly_score"])
        new_reasons_json = json.dumps(res["detection_reasons"])

        results_by_id[qid] = {
            "is_suspicious": new_flag,
            "anomaly_score": new_score,
            "detection_reasons": res["detection_reasons"],
        }

        if (
            bool(row["is_suspicious"]) != new_flag
            or abs(float(row["anomaly_score"] or 0.0) - new_score) > 1e-6
            or (row["detection_reasons"] or "[]") != new_reasons_json
        ):
            updates.append((new_flag, new_score, new_reasons_json, qid))

    if updates:
        with conn:
            with conn.cursor() as cur:
                execute_batch(
                    cur,
                    """
                    UPDATE dns_queries
                    SET is_suspicious = %s,
                        anomaly_score = %s,
                        detection_reasons = %s
                    WHERE query_id = %s;
                    """,
                    updates,
                )

    return results_by_id, analysis["baseline"]


# ---------------------------------------------------------------------------
# Step 4: Safe Parameterized Database Inserts & Queries
# ---------------------------------------------------------------------------

def insert_dns_query(
    conn,
    client_ip: str,
    query_domain: str,
    record_type: str,
    subdomain_length: int,
    shannon_entropy: float,
    is_suspicious: bool,
    query_timestamp: datetime | None = None,
) -> int:
    """Safely insert a DNS query record into dns_queries using parameterized SQL and return query_id."""
    if query_timestamp is None:
        query_timestamp = datetime.now(timezone.utc)

    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO dns_queries (
                    timestamp,
                    client_ip,
                    query_domain,
                    record_type,
                    subdomain_length,
                    shannon_entropy,
                    is_suspicious
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING query_id;
                """,
                (
                    query_timestamp,
                    client_ip,
                    query_domain,
                    record_type,
                    subdomain_length,
                    shannon_entropy,
                    is_suspicious,
                ),
            )
            return cur.fetchone()[0]


def fetch_dns_queries(conn, limit: int = 10) -> list[tuple]:
    """Fetch the most recent rows from dns_queries."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                query_id,
                timestamp,
                client_ip,
                query_domain,
                record_type,
                subdomain_length,
                shannon_entropy,
                is_suspicious
            FROM dns_queries
            ORDER BY query_id DESC
            LIMIT %s;
            """,
            (limit,),
        )
        return cur.fetchall()


def print_saved_queries(conn, limit: int = 10) -> None:
    """Query and display the most recent saved rows from dns_queries."""
    rows = fetch_dns_queries(conn, limit=limit)
    print(f"\nSaved rows in 'dns_queries' (latest {len(rows)}, most recent first):")
    for row in rows:
        q_id, ts, ip, domain, rec_type, sub_len, entropy, suspicious = row
        print(
            f"  [{q_id}] {ts.isoformat()} | {ip} | {rec_type:<5} | "
            f"len={sub_len:<2} | entropy={entropy:<6} | suspicious={str(suspicious):<5} | {domain}"
        )


# ---------------------------------------------------------------------------
# Step 5: Unified Pipeline & Live Packet Capture (with Simulation Fallback)
# ---------------------------------------------------------------------------

def qtype_to_str(qtype: int) -> str:
    """Convert a numeric DNS QTYPE value (from Scapy) to a readable record type string."""
    return DNS_RECORD_TYPES.get(qtype, f"TYPE{qtype}")


def process_dns_query(
    conn,
    client_ip: str,
    query_domain: str,
    record_type: str = "A",
    query_timestamp: datetime | None = None,
) -> dict:
    """
    Unified pipeline:
      1. Extract subdomain and subdomain_length
      2. Calculate Shannon entropy
      3. Log every DNS query (normal and suspicious) into PostgreSQL
      4. Run dynamic behavioral & statistical anomaly detection across all logged records
      5. Print an alert if flagged as suspicious
    """
    cleaned_domain = query_domain.strip().rstrip(".")
    clean_record_type = (record_type or "A").strip().upper()[:16]

    subdomain, sub_len = extract_subdomain(cleaned_domain)
    entropy = calculate_shannon_entropy(subdomain)

    query_id = insert_dns_query(
        conn=conn,
        client_ip=client_ip,
        query_domain=cleaned_domain,
        record_type=clean_record_type,
        subdomain_length=sub_len,
        shannon_entropy=entropy,
        is_suspicious=False,
        query_timestamp=query_timestamp,
    )

    results_by_id, _ = evaluate_all_logged_queries(conn)
    assessment = results_by_id.get(query_id, {})
    suspicious = bool(assessment.get("is_suspicious", False))
    anomaly_score = float(assessment.get("anomaly_score", 0.0))
    reasons = assessment.get("detection_reasons", [])

    if suspicious:
        print(
            f"  [ALERT] Suspicious DNS query (id={query_id}, score={anomaly_score:.4f}) | "
            f"client={client_ip} | type={clean_record_type} | "
            f"len={sub_len} | entropy={entropy} | domain={cleaned_domain}"
        )
        for reason in reasons:
            print(f"          -> {reason}")
    else:
        print(
            f"  [OK]    Logged DNS query (id={query_id}, score={anomaly_score:.4f}) | "
            f"client={client_ip} | type={clean_record_type} | "
            f"len={sub_len} | entropy={entropy} | domain={cleaned_domain}"
        )

    return {
        "query_id": query_id,
        "client_ip": client_ip,
        "query_domain": cleaned_domain,
        "record_type": clean_record_type,
        "subdomain": subdomain,
        "subdomain_length": sub_len,
        "shannon_entropy": entropy,
        "is_suspicious": suspicious,
        "anomaly_score": anomaly_score,
        "detection_reasons": reasons,
    }


def run_sample_test(conn) -> None:
    """Insert a small normal + suspicious test batch through process_dns_query and display saved rows."""
    sample_queries = [
        ("192.168.1.10", "www.example.com", "A"),
        ("192.168.1.25", "a9f8k3j2d9s8a7f6b4c1e0x5z2m7n8q4p6r9t1v3.bad-domain.com", "TXT"),
    ]

    print("\n[Mode: --test] Running sample DNS queries through pipeline...")
    for client_ip, domain, record_type in sample_queries:
        process_dns_query(conn, client_ip, domain, record_type)

    print_saved_queries(conn, limit=10)


def simulate_dns_stream(conn, count: int = 5, delay: float = 0.5) -> None:
    """Simulate a live stream of normal and tunneling DNS queries when live sniffing is unavailable."""
    simulated_traffic = [
        ("192.168.1.10", "www.example.com", "A"),
        ("192.168.1.12", "api.github.com", "AAAA"),
        ("192.168.1.25", "a9f8k3j2d9s8a7f6b4c1e0x5z2m7n8q4p6r9t1v3.bad-domain.com", "TXT"),
        ("192.168.1.15", "mail.google.com", "MX"),
        ("192.168.1.25", "4f7a9c2e8b1d6f0a3c5e7b9d2f4a6c8e.exfil-tunnel.net", "CNAME"),
    ]

    total = count if count > 0 else len(simulated_traffic)
    print(f"\n[Mode: --simulate] Streaming {total} simulated DNS queries (delay={delay}s)...")
    try:
        for i in range(total):
            client_ip, domain, record_type = simulated_traffic[i % len(simulated_traffic)]
            process_dns_query(conn, client_ip, domain, record_type)
            if i < total - 1 and delay > 0:
                time.sleep(delay)
    except KeyboardInterrupt:
        print("\nSimulation stopped by user.")

    print_saved_queries(conn, limit=10)


def sniff_dns_traffic(
    conn,
    interface: str | None = None,
    count: int = 0,
    delay: float = 0.5,
) -> None:
    """Capture live UDP port 53 DNS queries via Scapy, falling back cleanly to simulation if unavailable."""
    try:
        from scapy.all import DNS, DNSQR, IP, IPv6, sniff
    except ImportError:
        print(
            "\n[Warning] 'scapy' is not installed in this Python environment.\n"
            "  To enable live packet capture:\n"
            "    1. Install Scapy:  py -3.11 -m pip install scapy\n"
            "    2. On Windows, install Npcap (https://npcap.com/) and run as Administrator.\n"
            "  Falling back to simulation mode..."
        )
        simulate_dns_stream(conn, count=count if count > 0 else 5, delay=delay)
        return

    def handle_packet(packet) -> None:
        # Only process DNS queries (qr == 0), skipping DNS responses (qr == 1)
        if not (packet.haslayer(DNS) and packet.haslayer(DNSQR)):
            return
        if packet[DNS].qr != 0:
            return

        if packet.haslayer(IP):
            client_ip = packet[IP].src
        elif packet.haslayer(IPv6):
            client_ip = packet[IPv6].src
        else:
            return

        raw_qname = packet[DNSQR].qname
        if isinstance(raw_qname, bytes):
            query_domain = raw_qname.decode("utf-8", errors="replace").rstrip(".")
        else:
            query_domain = str(raw_qname).rstrip(".")

        if not query_domain:
            return

        record_type = qtype_to_str(packet[DNSQR].qtype)

        try:
            process_dns_query(conn, client_ip, query_domain, record_type)
        except Exception as err:
            print(f"  [Error] Failed to process packet for '{query_domain}': {err}", file=sys.stderr)

    iface_label = interface or "default"
    limit_label = f"{count} packets" if count > 0 else "unlimited (press Ctrl+C to stop)"
    print(f"\n[Mode: --sniff] Listening for live DNS queries on UDP port 53 (iface={iface_label}, {limit_label})...")

    try:
        sniff_kwargs = {
            "filter": "udp port 53",
            "prn": handle_packet,
            "store": False,
        }
        if interface:
            sniff_kwargs["iface"] = interface
        if count > 0:
            sniff_kwargs["count"] = count

        sniff(**sniff_kwargs)
    except KeyboardInterrupt:
        print("\nLive DNS capture stopped by user.")
    except (PermissionError, OSError, RuntimeError) as err:
        print(
            f"\n[Warning] Live packet capture could not start ({err}).\n"
            "  On Windows, make sure Npcap is installed and run your terminal as Administrator.\n"
            "  On Linux/macOS, run with sudo or CAP_NET_RAW.\n"
            "  Falling back to simulation mode..."
        )
        simulate_dns_stream(conn, count=count if count > 0 else 5, delay=delay)
        return

    print_saved_queries(conn, limit=10)


def parse_args() -> argparse.Namespace:
    """Parse command-line options for DNS-Tunnel-Guard."""
    parser = argparse.ArgumentParser(
        description="DNS-Tunnel-Guard: Monitor DNS queries for tunneling and log them to PostgreSQL."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--test",
        action="store_true",
        help="Insert sample normal + suspicious DNS records and display saved rows (default).",
    )
    mode_group.add_argument(
        "--sniff",
        action="store_true",
        help="Capture live DNS queries on UDP port 53 using Scapy (falls back to simulation if unavailable).",
    )
    mode_group.add_argument(
        "--simulate",
        action="store_true",
        help="Simulate a real-time stream of normal and tunneling DNS queries.",
    )
    parser.add_argument(
        "--iface",
        type=str,
        default=None,
        help="Optional network interface name for --sniff (default: system default).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Number of queries to capture/simulate (0 = run until Ctrl+C for --sniff; 5 default for --simulate).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.5,
        help="Seconds between simulated queries in --simulate or fallback mode (default: 0.5).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT current_database(), version();")
            db_name, pg_version = cur.fetchone()

        print(f"Connected to PostgreSQL database: {db_name}")
        print(f"Server: {pg_version.split(',')[0]}")

        ensure_dns_queries_table(conn)
        print("Verified 'dns_queries' table schema.")

        if args.sniff:
            sniff_dns_traffic(conn, interface=args.iface, count=args.count, delay=args.delay)
        elif args.simulate:
            simulate_dns_stream(conn, count=args.count if args.count > 0 else 5, delay=args.delay)
        else:
            run_sample_test(conn)

    except psycopg2.Error as err:
        print(f"Database error: {err}", file=sys.stderr)
        sys.exit(1)
    finally:
        if conn is not None:
            conn.close()


if __name__ == "__main__":
    main()
