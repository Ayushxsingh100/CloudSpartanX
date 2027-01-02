# The AI model fails

Alert `CsxAiModelFailing`, severity Medium. Rule: `max(csx_ai_model_failures) > 5`

## What it means

The model server does not answer. The facts are still shown.

## What to look at

The model server and `CSX_AI_URL`.

## What to do

Start the model server or switch AI off.
