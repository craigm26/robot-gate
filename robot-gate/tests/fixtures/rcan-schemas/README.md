Copies of rcan-spec `schemas/messages/authorize.json`, `pending_auth.json`,
`command.json` and `schemas/ruri.json`, taken from rcan-spec main at f81dfbe
(the same copies rcan-py's `rcan.hitl` tests use). `tests/test_hitl_authorize.py`
validates the PENDING_AUTH that `POST /v1/plan/dry-run` returns against them.
The only edit is the example `principal_id` in two `examples` blocks, which does not affect
validation. Refresh them when the spec changes.
