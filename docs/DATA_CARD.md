# Data card: sentences for the guard rule reader

- **What it is:** English sentences about AWS resources, each with the answer that the reader should give: one of 13 kinds of rule with its values, or "this must be a question".
- **Size:** 1,830 sentences to train, 128 to control the training, 306 for the test.
- **How it is made:** `tools/dataset/make_dataset.py` first chooses the answer and then writes a sentence from the patterns in `tools/dataset/sentences.py`. Every rule is built and proven by the product. The seed is `20261229`, and the same seed gives the same sentences.
- **Who wrote the patterns:** they were written for this project with the help of an AI coding assistant. No model was asked for the sentences or the answers while the data was made.
- **Customer data:** none. **Data copied from other projects:** none.
- **What is varied:** short, long and polite forms, other units (`90 minutes`, `half a day`), numbers as words, one typing error in about every seventh sentence, positive and negative forms.
- **Honest split:** a sentence pattern stands in one part only. Values of the test, like `6 hours` or `Postgres`, are not in the training. Two kinds of rule (`s3_encrypted`, `rds_deletion_protection`) are only in the test. The program stops with an error when a test sentence is nearly the same as a training sentence.
- **Where it is:** the test is `evals/guard_reader/test.jsonl`. The training part is made again with one command, and its hash is in `evals/guard_reader/README.md`.

## Limits

- The same author wrote the training and the test patterns, so the test is easier than sentences from real people. Before you trust a score, add at least 30 sentences from people who did not see this data.
- Only English. Only one rule in one sentence.
- Names of single resources are not in the data, because the program looks them up itself.
- A person should read a sample of the sentences before the training.
