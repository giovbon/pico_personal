CREATE TABLE console_settings (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    search_limit INTEGER NOT NULL CHECK(search_limit BETWEEN 1 AND 100),
    hybrid_search INTEGER NOT NULL CHECK(hybrid_search IN (0, 1))
);

INSERT INTO console_settings(id, search_limit, hybrid_search) VALUES (1, 20, 1);
