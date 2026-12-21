-- Cluster nodes may authenticate with SSH "none": gateways such as InstaBox put an access
-- token in the user name, so no password or private key is stored for those nodes.
-- Replacing a CHECK is not additive: deploy this release with bg-deploy.sh --restart.
ALTER TABLE cluster_nodes DROP CONSTRAINT IF EXISTS cluster_nodes_auth_type_check;
ALTER TABLE cluster_nodes ADD CONSTRAINT cluster_nodes_auth_type_check CHECK (auth_type IN ('key', 'password', 'none'));
