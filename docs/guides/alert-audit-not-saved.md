# An audit event could not be saved

Alert `CsxAuditNotSaved`, severity Critical. Rule: `sum(increase(csx_audit_write_failures_total[10m])) > 0`

## What it means

The program could not write the history. The action that needed it was not done.

## What to look at

Database space, rights of the database roles, the log around that time.

## What to do

Repair the database. Ask the person to do the action again. Do not write audit rows by hand.
