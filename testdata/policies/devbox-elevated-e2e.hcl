# What devbox-dev (and the acceptance test) gets: one throwaway KV subtree.
path "secret/data/devbox-e2e/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "secret/metadata/devbox-e2e/*" {
  capabilities = ["read", "list"]
}
path "sys/*" {
  capabilities = ["deny"]
}
path "auth/token/create*" {
  capabilities = ["deny"]
}
