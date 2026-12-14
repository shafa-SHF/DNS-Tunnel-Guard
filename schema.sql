-- PostgreSQL schema for DNS-Tunnel-Guard
-- Stores captured DNS query metadata and lexical features for tunneling detection.

CREATE TABLE IF NOT EXISTS dns_queries (
    query_id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    timestamp        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    client_ip        INET NOT NULL,
    query_domain     TEXT NOT NULL CHECK (char_length(trim(query_domain)) > 0),
    record_type      VARCHAR(16) NOT NULL CHECK (char_length(trim(record_type)) > 0),
    subdomain_length INTEGER NOT NULL CHECK (subdomain_length >= 0),
    shannon_entropy   DOUBLE PRECISION NOT NULL CHECK (shannon_entropy >= 0.0 AND shannon_entropy <= 8.0),
    is_suspicious     BOOLEAN NOT NULL DEFAULT FALSE,
    anomaly_score     DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    detection_reasons TEXT NOT NULL DEFAULT '[]'
);

-- Indexes for common DNS tunneling detection and forensic queries
CREATE INDEX IF NOT EXISTS idx_dns_queries_timestamp
    ON dns_queries (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_dns_queries_client_ip_timestamp
    ON dns_queries (client_ip, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_dns_queries_domain
    ON dns_queries (query_domain);

CREATE INDEX IF NOT EXISTS idx_dns_queries_record_type
    ON dns_queries (record_type);

CREATE INDEX IF NOT EXISTS idx_dns_queries_anomaly_features
    ON dns_queries (shannon_entropy DESC, subdomain_length DESC);

-- Documentation comments
COMMENT ON TABLE dns_queries IS 'Captured DNS queries with lexical features used for DNS tunneling detection.';
COMMENT ON COLUMN dns_queries.query_id IS 'Unique auto-incrementing identifier for each logged DNS query.';
COMMENT ON COLUMN dns_queries.timestamp IS 'Timestamp with time zone when the DNS query was observed.';
COMMENT ON COLUMN dns_queries.client_ip IS 'IPv4 or IPv6 address of the requesting client.';
COMMENT ON COLUMN dns_queries.query_domain IS 'Fully qualified domain name (FQDN) requested in the DNS query.';
COMMENT ON COLUMN dns_queries.record_type IS 'DNS resource record type (e.g., A, AAAA, TXT, CNAME, MX, NULL).';
COMMENT ON COLUMN dns_queries.subdomain_length IS 'Character length of the subdomain portion of the queried domain.';
COMMENT ON COLUMN dns_queries.shannon_entropy IS 'Base-2 Shannon entropy (in bits, 0.0 to 8.0) calculated over the subdomain.';
COMMENT ON COLUMN dns_queries.is_suspicious IS 'Flag indicating whether the DNS query was flagged as suspicious by dynamic anomaly detection.';
COMMENT ON COLUMN dns_queries.anomaly_score IS 'Dynamic behavioral and statistical anomaly score in [0.0, 1.0].';
COMMENT ON COLUMN dns_queries.detection_reasons IS 'JSON array of dynamic lexical and behavioral reasons explaining why the query was flagged.';
