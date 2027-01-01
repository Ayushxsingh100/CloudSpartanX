# Traces are not sent

Alert `CsxTracesNotSent`, severity Medium. Rule: `sum(increase(csx_trace_export_failures_total[10m])) > 10`

## What it means

The collector does not answer. The product works, but requests cannot be followed there.

## What to look at

The collector and `CSX_OTLP_ENDPOINT`.

## What to do

Start the collector.
