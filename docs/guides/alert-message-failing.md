# A message fails for more than 2 hours

Alert `CsxMessageFailing`, severity Critical. Rule: `max(csx_message_oldest_failing_age_seconds) > 7200`

## What it means

A connection does not get news, so people may not hear of a problem.

## What to look at

The connection page: state, reason and last messages.

## What to do

Repair the secret or the other server, test the connection, send failed messages again.
