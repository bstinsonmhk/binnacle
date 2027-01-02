-- "protocol" can also be 2 dot (DNS over TLS) and 3 doh (DNS over HTTPS). Rows from
-- before have 1 tcp at most, because there was neither. Only the view has to change.
DROP VIEW query_log;
CREATE VIEW query_log AS
SELECT
    q.id AS id,
    r.token || '-' || q.sequence AS event_id,
    r.instance AS instance,
    strftime('%Y-%m-%dT%H:%M:%fZ', (q.id >> 20) / 1000.0, 'unixepoch') AS time,
    c.address AS client,
    CASE q.protocol
        WHEN 0 THEN 'udp' WHEN 1 THEN 'tcp' WHEN 2 THEN 'dot' WHEN 3 THEN 'doh'
    END AS protocol,
    n.name AS name,
    CASE q.type
        WHEN 1 THEN 'A' WHEN 2 THEN 'NS' WHEN 5 THEN 'CNAME' WHEN 6 THEN 'SOA'
        WHEN 12 THEN 'PTR' WHEN 15 THEN 'MX' WHEN 16 THEN 'TXT' WHEN 28 THEN 'AAAA'
        WHEN 33 THEN 'SRV' WHEN 43 THEN 'DS' WHEN 48 THEN 'DNSKEY' WHEN 64 THEN 'SVCB'
        WHEN 65 THEN 'HTTPS' WHEN 257 THEN 'CAA' ELSE 'TYPE' || q.type
    END AS type,
    CASE q.rcode
        WHEN 0 THEN 'NOERROR' WHEN 1 THEN 'FORMERR' WHEN 2 THEN 'SERVFAIL'
        WHEN 3 THEN 'NXDOMAIN' WHEN 4 THEN 'NOTIMP' WHEN 5 THEN 'REFUSED'
        ELSE 'RCODE' || q.rcode
    END AS rcode,
    CASE q.outcome
        WHEN 0 THEN 'answered' WHEN 1 THEN 'blocked' WHEN 2 THEN 'allowed'
        WHEN 3 THEN 'cached' WHEN 4 THEN 'failed'
    END AS outcome,
    l.name AS list,
    a.name AS allow,
    CASE q.cache
        WHEN 0 THEN 'hit' WHEN 1 THEN 'stale' WHEN 2 THEN 'miss'
        WHEN 3 THEN 'remembered_failure'
    END AS cache,
    CASE q.dnssec
        WHEN 0 THEN 'secure' WHEN 1 THEN 'insecure' WHEN 2 THEN 'bogus'
        WHEN 3 THEN 'unchecked'
    END AS dnssec,
    q.total / 1000.0 AS total_ms,
    q.upstream / 1000.0 AS upstream_ms,
    q.failure AS failure
FROM queries q
JOIN runs r ON r.id = q.run
JOIN clients c ON c.id = q.client
JOIN names n ON n.id = q.name
LEFT JOIN rules l ON l.id = q.list
LEFT JOIN rules a ON a.id = q.allow;
