CREATE TABLE "network_connections" (
"connection_id" INTEGER,
  "duration" INTEGER,
  "protocol_type" TEXT,
  "service" TEXT,
  "flag" TEXT,
  "src_bytes" INTEGER,
  "dst_bytes" INTEGER,
  "land" INTEGER,
  "wrong_fragment" INTEGER,
  "urgent" INTEGER,
  "hot" INTEGER,
  "num_failed_logins" INTEGER,
  "logged_in" INTEGER,
  "num_compromised" INTEGER,
  "root_shell" INTEGER,
  "su_attempted" INTEGER,
  "num_root" INTEGER,
  "num_file_creations" INTEGER,
  "num_shells" INTEGER,
  "num_access_files" INTEGER,
  "num_outbound_cmds" INTEGER,
  "is_host_login" INTEGER,
  "is_guest_login" INTEGER,
  "count" INTEGER,
  "srv_count" INTEGER,
  "serror_rate" REAL,
  "srv_serror_rate" REAL,
  "rerror_rate" REAL,
  "srv_rerror_rate" REAL,
  "same_srv_rate" REAL,
  "diff_srv_rate" REAL,
  "srv_diff_host_rate" REAL,
  "dst_host_count" INTEGER,
  "dst_host_srv_count" INTEGER,
  "dst_host_same_srv_rate" REAL,
  "dst_host_diff_srv_rate" REAL,
  "dst_host_same_src_port_rate" REAL,
  "dst_host_srv_diff_host_rate" REAL,
  "dst_host_serror_rate" REAL,
  "dst_host_srv_serror_rate" REAL,
  "dst_host_rerror_rate" REAL,
  "dst_host_srv_rerror_rate" REAL,
  "attack_type" TEXT,
  "difficulty" INTEGER,
  "label" INTEGER,
  "dataset" TEXT
);

CREATE TABLE predictions (
    prediction_id INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id INTEGER NOT NULL,
    model_name TEXT NOT NULL,
    predicted_label INTEGER NOT NULL,
    actual_label INTEGER NOT NULL,
    correct INTEGER NOT NULL,
    FOREIGN KEY (connection_id)
        REFERENCES network_connections(connection_id)
);

CREATE INDEX "ix_network_connections_connection_id"ON "network_connections" ("connection_id");

CREATE UNIQUE INDEX connection_id_index
ON network_connections(connection_id);

