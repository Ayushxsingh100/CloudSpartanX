# A check job waits for more than 15 minutes

Alert `CsxJobStuck`, severity Critical. Rule: `max(csx_jobs_oldest_age_seconds) > 900`

## What it means

The worker does not run or cannot finish. New checks give no result.

## What to look at

Is the worker running? Its logs `job_processed` and `worker_error`.

## What to do

Start the worker again. A job that was running is taken again after a minute.
