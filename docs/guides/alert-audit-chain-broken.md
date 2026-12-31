# The audit chain is broken

Alert `CsxAuditChainBroken`, severity Critical. Rule: `max(csx_audit_chain_broken) > 0`

## What it means

An audit event was changed or removed outside the product.

## What to look at

The incident of the project, `GET /v1/projects/{id}/audit`, who had access to the database.

## What to do

Treat it as an attack: keep a copy of the database, stop approvals, end tokens, find out who wrote.
