# Read/write on KV v2 under secret/, nothing else. The default policy still
# gives lookup-self/renew-self/revoke-self.
path "secret/data/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "secret/metadata/*" {
  capabilities = ["read", "list", "delete", "update"]
}
path "secret/delete/*" {
  capabilities = ["update"]
}
path "secret/undelete/*" {
  capabilities = ["update"]
}
# Explicit denies win over any grant, including a future one.
path "sys/*" {
  capabilities = ["deny"]
}
path "auth/token/create*" {
  capabilities = ["deny"]
}
path "secret/data/bao-broker/*" {
  capabilities = ["deny"]
}
path "secret/metadata/bao-broker/*" {
  capabilities = ["deny"]
}
