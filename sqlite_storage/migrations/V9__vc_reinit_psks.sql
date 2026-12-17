-- One reinit resumption PSK, with its secret, per group.
CREATE TABLE vc_reinit_psks (
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    reinit_psk BLOB NOT NULL,
    PRIMARY KEY (group_id)
);
