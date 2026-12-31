# Prometheus cannot read a program

Alert `CsxProgramDown`, severity High. Rule: `up{job="cloudspartanx"} == 0`

## What it means

Its numbers are missing, so other alerts may stay quiet.

## What to look at

The container and `CSX_METRICS_PORT`.

## What to do

Start the program or set the port again.
