# The API answers with errors

Alert `CsxApiErrors`, severity Critical. Rule: `sum(rate(csx_http_errors_total[5m])) > 0.05`

## What it means

More than 3 requests a minute end with an error of the server.

## What to look at

The log lines `unhandled_error` and `database_error`; their `request_id` shows the request.

## What to do

Fix the cause. If it started with a new version, go back to the version before.
