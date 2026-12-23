-- macOS nodes can lock the whole Mac's outbound traffic to the upstream proxies of their slots
-- (pf ruleset installed over SSH with sudo). Additive: old releases ignore the column.
ALTER TABLE cluster_nodes ADD COLUMN IF NOT EXISTS egress_lock BOOLEAN NOT NULL DEFAULT FALSE;
