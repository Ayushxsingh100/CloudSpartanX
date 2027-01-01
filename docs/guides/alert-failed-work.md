# Messages or jobs ended as failed

Alert `CsxFailedWork`, severity High. Rule: `max(csx_messages{status="failed"}) > 0`

## What it means

Something was given up after all tries.

## What to look at

Connection page and jobs page.

## What to do

Repair the cause, then send or try again.
