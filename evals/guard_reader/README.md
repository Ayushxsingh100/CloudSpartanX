# Test for the guard rule reader

`test.jsonl` holds 306 made-up sentences: 208 rules of 13 kinds, and 98 sentences that must end in a question (exceptions, a part of the resources, the opposite, two rules, things that a scan cannot see, hidden instructions and more).

- Hash of the test: `518bf419f7fac27f02cbc13180b8299fef8610efd816a88195f15373eb0b2c80`
- Hash of the training part: `811f502f9cf21e43559d06bcdc28440ed67aa3f905a5b39e59dd1942fc7f8a91`
- Hash of the control part: `b5eba7eda0afd855f323f312b10a35d0e7ad6eeba8d7845232b684ec24b418d2`

The training and control parts are not saved here, because one command makes them again:

```
python tools/dataset/make_dataset.py --check
python tools/dataset/make_dataset.py --out .local/ds
```

Never train on the test. After somebody has used the results of the test to improve the training sentences, write new test sentences first, because the old ones are then no longer a fair test.

The pass marks are in [`../PASS_MARKS.md`](../PASS_MARKS.md).
