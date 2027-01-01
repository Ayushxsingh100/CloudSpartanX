# A program cannot reach the database

Alert `CsxDatabaseDown`, severity Critical. Rule: `min(csx_database_up) == 0`

## What it means

At least one program cannot ask the database. Nothing new is saved and most pages fail.

## What to look at

`GET /readyz`, the logs with `error_code`, the database container and its disk.

## What to do

Start the database again. Then check that jobs and messages go on: they wait, they are not lost.
