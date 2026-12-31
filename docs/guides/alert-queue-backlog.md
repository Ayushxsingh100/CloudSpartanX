# Many jobs wait

Alert `CsxQueueBacklog`, severity High. Rule: `max(csx_jobs{status="queued"}) > 50`

## What it means

Checks come faster than the worker does them.

## What to look at

The dashboard Operations.

## What to do

Start one more worker.
