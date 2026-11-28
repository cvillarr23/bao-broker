# The broker's own policy: mint from the devbox-elevated token role, and
# revoke/look up tokens by accessor. Nothing else.
path "auth/token/create/devbox-elevated" {
  capabilities = ["update"]
}
path "auth/token/revoke-accessor" {
  capabilities = ["update"]
}
path "auth/token/lookup-accessor" {
  capabilities = ["update"]
}
