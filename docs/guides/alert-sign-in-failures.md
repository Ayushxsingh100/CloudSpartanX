# Many sign-ins were refused

Alert `CsxSignInFailures`, severity High. Rule: `sum(increase(csx_sign_in_failures_total[10m])) > 20`

## What it means

Somebody may be trying tokens, or a program uses an old one.

## What to look at

The incidents, the log lines with status 401.

## What to do

End the tokens of the person, block the address at your proxy.
