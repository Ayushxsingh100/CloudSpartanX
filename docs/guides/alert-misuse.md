# An incident is open

Alert `CsxMisuse`, severity High. Rule: `sum by (kind) (csx_incidents_open) > 0`

## What it means

The program noticed misuse or a broken safety rule. The kind says which.

## What to look at

The incident with its line of time and evidence.

## What to do

Contain it (end tokens, pause, AI off, stop approvals), find the cause, close it with a result.

Wrong tokens and searches for projects of others belong to no project, so no owner can close them.
The program closes them after a day without new tries. Look at the address or the person in the
logs of the API and stop them outside the product, for example in the firewall.
