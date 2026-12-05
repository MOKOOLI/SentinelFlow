# Stripe webhook conflict handling — fail closed

This hardening stage closes a subtle tenant-isolation gap in PostgreSQL upserts.

## Conflict behavior
- Subscription writes use `RETURNING tenant_id`; if the tenant's unique subscription slot is occupied by a non-Stripe provider, the conditional upsert returns no row and the event transaction is rejected.
- Invoice writes also require a returned row. A globally unique Stripe invoice reference already associated with another tenant is rejected instead of being silently treated as processed.
- Checkout customer mapping updates require a returned row, so a concurrent mapping change cannot be ignored.
- Invoice currency is checked as three uppercase alphabetic characters before persistence; database constraints remain the final validation boundary.

## Atomicity
A failed conditional write raises a safe processing error. The surrounding transaction rolls back the receipt claim and every billing mutation, allowing a corrected/retried event to be handled without a false processed receipt.

## Scope
This change does not add a webhook route, provision database roles, change RLS, or configure Stripe/Neon/Render secrets. The processor remains disabled until a separately reviewed database permission boundary and verified ingress are implemented.
