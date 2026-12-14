"""
DNS-Tunnel-Guard — Flask API Backend
Processes and logs all incoming DNS queries (normal and suspicious) into PostgreSQL,
runs dynamic behavioral & statistical anomaly detection across all logged records
without hardcoded threshold limits, and serves JSON telemetry for the dashboard.
"""

from datetime import datetime, timezone
import ipaddress
import json
import os
from flask import Flask, jsonify, request, send_from_directory
import psycopg2
from psycopg2.extras import RealDictCursor, execute_batch

from anomaly_detector import analyze_records, extract_lexical_features

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None

if load_dotenv is not None:
    load_dotenv()

app = Flask(__name__)

DASHBOARD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard")
CORS_ORIGIN = os.getenv("CORS_ORIGIN", "*")
DEFAULT_LIMIT = 50
MAX_LIMIT = 500


def get_db_connection():
    """Create and return a PostgreSQL connection using credentials from .env / environment."""
    return psycopg2.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=int(os.getenv("DB_PORT", "5432")),
        dbname=os.getenv("DB_NAME", "dns_guard"),
        user=os.getenv("DB_USER", "postgres"),
        password=os.getenv("DB_PASSWORD", ""),
    )


def ensure_schema(conn) -> None:
    """Ensure dns_queries and dynamic anomaly metadata columns exist."""
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS dns_queries (
                    query_id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    timestamp         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    client_ip         INET NOT NULL,
                    query_domain      TEXT NOT NULL CHECK (char_length(trim(query_domain)) > 0),
                    record_type       VARCHAR(16) NOT NULL CHECK (char_length(trim(record_type)) > 0),
                    subdomain_length  INTEGER NOT NULL CHECK (subdomain_length >= 0),
                    shannon_entropy   DOUBLE PRECISION NOT NULL CHECK (shannon_entropy >= 0.0 AND shannon_entropy <= 8.0),
                    is_suspicious     BOOLEAN NOT NULL DEFAULT FALSE,
                    anomaly_score     DOUBLE PRECISION NOT NULL DEFAULT 0.0,
                    detection_reasons TEXT NOT NULL DEFAULT '[]'
                );
                """
            )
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


def _parse_reasons(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except (ValueError, TypeError):
        return []


def recalculate_anomalies(conn) -> tuple[dict[int, dict], dict, int]:
    """
    Evaluate all logged DNS records dynamically using behavioral + statistical
    anomaly detection and persist updated classifications and scores to PostgreSQL.

    Returns (results_by_query_id, baseline_summary, updated_row_count).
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

    return results_by_id, analysis["baseline"], len(updates)


def _validate_incoming_query(item: dict) -> tuple[dict | None, str | None]:
    """Validate and normalize a single incoming DNS query JSON object."""
    if not isinstance(item, dict):
        return None, "Each query entry must be a JSON object."

    raw_ip = str(item.get("client_ip", "")).strip()
    if not raw_ip:
        return None, "Missing required field: 'client_ip'."
    try:
        client_ip = str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return None, f"Invalid 'client_ip': '{raw_ip}'."

    raw_domain = str(item.get("query_domain", "")).strip().rstrip(".")
    if not raw_domain:
        return None, "Missing required field: 'query_domain'."

    record_type = str(item.get("record_type", "A") or "A").strip().upper()[:16]
    if not record_type:
        record_type = "A"

    raw_ts = item.get("timestamp")
    if raw_ts is None or raw_ts == "":
        query_ts = datetime.now(timezone.utc)
    else:
        try:
            query_ts = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
            if query_ts.tzinfo is None:
                query_ts = query_ts.replace(tzinfo=timezone.utc)
        except ValueError:
            return None, f"Invalid ISO-8601 'timestamp': '{raw_ts}'."

    lex = extract_lexical_features(raw_domain)
    return (
        {
            "timestamp": query_ts,
            "client_ip": client_ip,
            "query_domain": lex.cleaned_domain,
            "record_type": record_type,
            "subdomain_length": lex.subdomain_length,
            "shannon_entropy": lex.shannon_entropy,
        },
        None,
    )


@app.after_request
def add_cors_headers(response):
    """Allow frontend dashboards (e.g. React/Vue/static HTML) to call this API."""
    response.headers["Access-Control-Allow-Origin"] = CORS_ORIGIN
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@app.route("/", methods=["GET"])
def serve_dashboard():
    """Serve the frontend dashboard index page."""
    return send_from_directory(DASHBOARD_DIR, "index.html")


@app.route("/<path:filename>", methods=["GET"])
def serve_dashboard_assets(filename: str):
    """Serve static frontend assets (CSS/JS) from the dashboard directory."""
    return send_from_directory(DASHBOARD_DIR, filename)


@app.route("/api/health", methods=["GET"])
def health_check():
    """Verify the Flask app can reach PostgreSQL."""
    conn = None
    try:
        conn = get_db_connection()
        with conn.cursor() as cur:
            cur.execute("SELECT 1;")
        return jsonify({"status": "ok", "database": "connected"}), 200
    except psycopg2.Error as err:
        return jsonify({"status": "error", "database": "disconnected", "detail": str(err)}), 500
    finally:
        if conn is not None:
            conn.close()


@app.route("/api/dns-queries", methods=["POST"])
def ingest_dns_queries():
    """
    Process and log ALL incoming DNS queries (normal and suspicious alike) into PostgreSQL,
    then run dynamic behavioral & statistical anomaly detection across all logged records.

    Accepts either:
      - A single JSON object: {"client_ip": "...", "query_domain": "...", "record_type": "A"}
      - A batch payload:      {"queries": [ {...}, {...} ]} or [ {...}, {...} ]
    """
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "Request body must be valid JSON."}), 400

    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, dict) and "queries" in payload:
        if not isinstance(payload["queries"], list):
            return jsonify({"error": "'queries' must be a JSON array."}), 400
        raw_items = payload["queries"]
    elif isinstance(payload, dict):
        raw_items = [payload]
    else:
        return jsonify({"error": "Unsupported JSON payload format."}), 400

    if not raw_items:
        return jsonify({"error": "No DNS queries provided."}), 400

    validated_items: list[dict] = []
    for idx, item in enumerate(raw_items):
        parsed, err = _validate_incoming_query(item)
        if err:
            return jsonify({"error": f"Item {idx}: {err}"}), 400
        validated_items.append(parsed)

    conn = None
    try:
        conn = get_db_connection()
        ensure_schema(conn)

        inserted_rows: list[dict] = []
        with conn:
            with conn.cursor() as cur:
                for entry in validated_items:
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
                        VALUES (%s, %s, %s, %s, %s, %s, FALSE)
                        RETURNING query_id, timestamp;
                        """,
                        (
                            entry["timestamp"],
                            entry["client_ip"],
                            entry["query_domain"],
                            entry["record_type"],
                            entry["subdomain_length"],
                            entry["shannon_entropy"],
                        ),
                    )
                    qid, saved_ts = cur.fetchone()
                    inserted_rows.append(
                        {
                            "query_id": qid,
                            "timestamp": saved_ts.isoformat() if saved_ts else None,
                            "client_ip": entry["client_ip"],
                            "query_domain": entry["query_domain"],
                            "record_type": entry["record_type"],
                            "subdomain_length": entry["subdomain_length"],
                            "shannon_entropy": entry["shannon_entropy"],
                        }
                    )

        # Dynamically re-evaluate all logged records (normal + suspicious) so subtle
        # cross-query tunneling campaigns are detected in real time.
        results_by_id, baseline, updated_count = recalculate_anomalies(conn)

        for row in inserted_rows:
            assessment = results_by_id.get(row["query_id"], {})
            row["is_suspicious"] = assessment.get("is_suspicious", False)
            row["anomaly_score"] = assessment.get("anomaly_score", 0.0)
            row["detection_reasons"] = assessment.get("detection_reasons", [])

        return jsonify(
            {
                "logged_count": len(inserted_rows),
                "reclassified_records": updated_count,
                "baseline": baseline,
                "queries": inserted_rows,
            }
        ), 201

    except psycopg2.Error as err:
        return jsonify({"error": "Failed to log DNS queries.", "detail": str(err)}), 500
    finally:
        if conn is not None:
            conn.close()


@app.route("/api/dns-queries/analyze", methods=["POST"])
def analyze_all_dns_queries():
    """Re-run dynamic behavioral & anomaly detection across all logged records in dns_queries."""
    conn = None
    try:
        conn = get_db_connection()
        ensure_schema(conn)
        results_by_id, baseline, updated_count = recalculate_anomalies(conn)
        suspicious_count = sum(1 for r in results_by_id.values() if r["is_suspicious"])

        return jsonify(
            {
                "total_records": len(results_by_id),
                "suspicious_count": suspicious_count,
                "normal_count": len(results_by_id) - suspicious_count,
                "updated_records": updated_count,
                "baseline": baseline,
            }
        ), 200
    except psycopg2.Error as err:
        return jsonify({"error": "Anomaly analysis failed.", "detail": str(err)}), 500
    finally:
        if conn is not None:
            conn.close()


@app.route("/api/dns-queries", methods=["GET"])
def get_dns_queries():
    """
    Retrieve the latest records from the dns_queries table as JSON.

    Optional query parameters:
      - limit: number of rows to return (default 50, max 500)
      - suspicious: filter by is_suspicious ("true" or "false")
    """
    raw_limit = request.args.get("limit", default=str(DEFAULT_LIMIT))
    try:
        limit = int(raw_limit)
    except ValueError:
        return jsonify({"error": "Invalid 'limit' parameter; must be an integer."}), 400

    limit = max(1, min(limit, MAX_LIMIT))

    suspicious_param = request.args.get("suspicious")
    suspicious_filter = None
    if suspicious_param is not None:
        lowered = suspicious_param.strip().lower()
        if lowered == "true":
            suspicious_filter = True
        elif lowered == "false":
            suspicious_filter = False
        else:
            return jsonify({"error": "Invalid 'suspicious' parameter; use 'true' or 'false'."}), 400

    conn = None
    try:
        conn = get_db_connection()
        ensure_schema(conn)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            if suspicious_filter is None:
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
                    ORDER BY timestamp DESC, query_id DESC
                    LIMIT %s;
                    """,
                    (limit,),
                )
            else:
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
                    WHERE is_suspicious = %s
                    ORDER BY timestamp DESC, query_id DESC
                    LIMIT %s;
                    """,
                    (suspicious_filter, limit),
                )

            rows = cur.fetchall()

        records = [
            {
                "query_id": row["query_id"],
                "timestamp": row["timestamp"].isoformat() if row["timestamp"] else None,
                "client_ip": row["client_ip"],
                "query_domain": row["query_domain"],
                "record_type": row["record_type"],
                "subdomain_length": row["subdomain_length"],
                "shannon_entropy": row["shannon_entropy"],
                "is_suspicious": row["is_suspicious"],
                "anomaly_score": round(float(row["anomaly_score"] or 0.0), 4),
                "detection_reasons": _parse_reasons(row["detection_reasons"]),
            }
            for row in rows
        ]

        return jsonify(
            {
                "count": len(records),
                "limit": limit,
                "queries": records,
            }
        ), 200

    except psycopg2.Error as err:
        return jsonify({"error": "Database query failed.", "detail": str(err)}), 500
    finally:
        if conn is not None:
            conn.close()


if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "true").lower() == "true"
    app.run(host=host, port=port, debug=debug)
