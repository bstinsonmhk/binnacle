-- Names, addresses and lists, each stored once. Rows of the first two are deleted
-- with the last query that uses them.
CREATE TABLE names (
    id INTEGER PRIMARY KEY,
    -- www.example.com
    name TEXT NOT NULL,
    -- com.example.www, to find everything under a domain
    reversed TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE clients (
    id INTEGER PRIMARY KEY,
    address TEXT NOT NULL UNIQUE
) STRICT;
-- Blocklist sources and allow rules. Few, and chosen by the operator.
CREATE TABLE rules (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
) STRICT;

-- Processes that have written here. The token is random, so that instances with the
-- same name stay apart.
CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    token TEXT NOT NULL UNIQUE,
    instance TEXT NOT NULL
) STRICT;

CREATE TABLE queries (
    -- Milliseconds since 1970 * 2^20 + a counter
    id INTEGER PRIMARY KEY,
    -- The event id is the token of the run, "-", and this number
    run INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    client INTEGER NOT NULL,
    name INTEGER NOT NULL,
    -- 0 answered, 1 blocked, 2 allowed, 3 cached, 4 failed
    outcome INTEGER NOT NULL,
    -- 0 udp, 1 tcp
    protocol INTEGER NOT NULL,
    -- As in DNS messages
    type INTEGER NOT NULL,
    rcode INTEGER NOT NULL,
    -- 0 secure, 1 insecure, 2 bogus, 3 unchecked
    dnssec INTEGER NOT NULL,
    -- 0 hit, 1 stale, 2 miss, 3 remembered failure; NULL if the cache was not asked
    cache INTEGER,
    -- Rows of "rules"
    list INTEGER,
    allow INTEGER,
    -- Microseconds
    total INTEGER NOT NULL,
    upstream INTEGER,
    -- Why it failed, if it did
    failure TEXT
) STRICT;
CREATE INDEX queries_client ON queries (client);
CREATE INDEX queries_name ON queries (name);
CREATE INDEX queries_outcome ON queries (outcome);

CREATE VIEW query_log AS
SELECT
    q.id AS id,
    r.token || '-' || q.sequence AS event_id,
    r.instance AS instance,
    strftime('%Y-%m-%dT%H:%M:%fZ', (q.id >> 20) / 1000.0, 'unixepoch') AS time,
    c.address AS client,
    CASE q.protocol WHEN 0 THEN 'udp' WHEN 1 THEN 'tcp' END AS protocol,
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
