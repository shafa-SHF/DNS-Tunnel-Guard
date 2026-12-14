import json
import math
import os
import sys
from collections import Counter
import psycopg2
from psycopg2.extras import RealDictCursor, execute_batch
from scapy.all import DNS, DNSQR, IP, IPv6, conf, get_working_ifaces, sniff

from anomaly_detector import analyze_records

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

if load_dotenv is not None:
    load_dotenv()

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = int(os.getenv("DB_PORT", "5432"))
DB_NAME = os.getenv("DB_NAME", "dns_guard")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")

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


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    score = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return 0.0 if abs(score) < 1e-12 else round(score, 4)


def extract_subdomain(domain: str) -> str:
    labels = [label for label in domain.strip().rstrip(".").split(".") if label]
    if len(labels) <= 2:
        return ""
    return ".".join(labels[:-2])


def qtype_to_str(qtype: int) -> str:
    return DNS_RECORD_TYPES.get(qtype, f"TYPE{qtype}")


def ensure_anomaly_columns(conn) -> None:
    """Make sure anomaly_score and detection_reasons columns exist on dns_queries."""
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                ALTER TABLE dns_queries
                    ADD COLUMN IF NOT EXISTS anomaly_score DOUBLE PRECISION NOT NULL DEFAULT 0.0;
                """
            )
            cur.execute(
                """
                ALTER TABLE dns_queries
                    ADD COLUMN IF NOT EXISTS detection_reasons TEXT NOT NULL DEFAULT '[]';
                """
            )


def score_and_update_records(conn) -> dict[int, dict]:
    """
    Run dynamic behavioral & statistical anomaly detection across all logged
    records in dns_queries and persist updated scores/flags/reasons to PostgreSQL.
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

    return results_by_id


def get_active_interfaces() -> list:
    """Return all active Scapy network interfaces with usable IP addresses."""
    active = []
    for iface in conf.ifaces.values():
        if not iface.is_valid():
            continue

        flags = getattr(iface, "flags", None)
        flag_str = str(flags) if flags is not None else ""
        is_loopback = "LOOPBACK" in flag_str

        if flags is not None:
            if "UP" not in flag_str:
                continue
            if "DISCONNECTED" in flag_str and not is_loopback:
                continue

        ip = str(getattr(iface, "ip", "") or "").strip()
        ips = getattr(iface, "ips", {}) or {}
        ipv4_list = [addr for addr in (ips.get(4, []) or []) if addr and not addr.startswith("169.254.") and addr != "0.0.0.0"]
        ipv6_list = [addr for addr in (ips.get(6, []) or []) if addr and not addr.lower().startswith("fe80:")]

        has_usable_ip = (
            (ip and not ip.startswith("169.254.") and ip != "0.0.0.0")
            or bool(ipv4_list)
            or bool(ipv6_list)
        )
        if not has_usable_ip:
            continue

        active.append(iface)

    if not active:
        active = [iface for iface in get_working_ifaces() if iface.is_valid()]

    return active


def format_interface_label(iface) -> str:
    """Format an interface's name, description, and IP for startup display."""
    name = getattr(iface, "name", None) or str(iface)
    desc = getattr(iface, "description", None)
    ip = getattr(iface, "ip", None)
    parts = [name]
    if desc and desc != name:
        parts.append(f"({desc})")
    if ip:
        parts.append(f"[{ip}]")
    return " ".join(parts)


def main() -> None:
    conn = psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD,
    )
    ensure_anomaly_columns(conn)

    active_ifaces = get_active_interfaces()
    if not active_ifaces:
        print("No active network interfaces found for Scapy.", file=sys.stderr, flush=True)
        conn.close()
        sys.exit(1)

    def handle_packet(packet) -> None:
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
            domain = raw_qname.decode("utf-8", errors="replace").strip().rstrip(".")
        else:
            domain = str(raw_qname).strip().rstrip(".")

        if not domain:
            return

        record_type = qtype_to_str(packet[DNSQR].qtype)
        subdomain = extract_subdomain(domain)
        sub_len = len(subdomain)
        entropy = shannon_entropy(subdomain)
        sniffed_on = getattr(packet, "sniffed_on", None)
        iface_name = getattr(sniffed_on, "name", sniffed_on) or "unknown"

        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO dns_queries (client_ip, query_domain, record_type, subdomain_length, shannon_entropy)
                        VALUES (%s, %s, %s, %s, %s)
                        RETURNING query_id;
                        """,
                        (client_ip, domain, record_type, sub_len, entropy),
                    )
                    query_id = cur.fetchone()[0]
        except psycopg2.Error as err:
            print(f"Database insert error for '{domain}': {err}", file=sys.stderr, flush=True)
            return

        # Automatically score and update PostgreSQL right after inserting
        try:
            results_by_id = score_and_update_records(conn)
            assessment = results_by_id.get(query_id, {})
            is_suspicious = bool(assessment.get("is_suspicious", False))
            anomaly_score = float(assessment.get("anomaly_score", 0.0))
            reasons = assessment.get("detection_reasons", [])
            status_label = "SUSPICIOUS" if is_suspicious else "NORMAL"

            print(
                f"[{status_label:<10}] (id={query_id}, score={anomaly_score:.4f}) "
                f"[{iface_name}] {client_ip} -> {domain} ({record_type}) | len={sub_len} | entropy={entropy}",
                flush=True,
            )
            if is_suspicious and reasons:
                for reason in reasons:
                    print(f"             -> {reason}", flush=True)
        except Exception as err:
            print(
                f"[UNSCORED  ] (id={query_id}) [{iface_name}] {client_ip} -> {domain} ({record_type}) "
                f"| len={sub_len} | entropy={entropy} | scoring error: {err}",
                file=sys.stderr,
                flush=True,
            )

    print(
        f"Connected to PostgreSQL ({DB_HOST}:{DB_PORT}/{DB_NAME}).",
        flush=True,
    )
    print(
        f"Listening for live DNS queries on UDP port 53 across {len(active_ifaces)} active interface(s):",
        flush=True,
    )
    for iface in active_ifaces:
        print(f"  - {format_interface_label(iface)}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)

    try:
        sniff(iface=active_ifaces, filter="udp port 53", prn=handle_packet, store=False)
    except KeyboardInterrupt:
        print("\nStopped DNS collector.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
