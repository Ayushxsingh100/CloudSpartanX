# Parts adapted from Ward

**Author:** Vanshdeep Srivastava
**Source:** https://github.com/Vanshdeep001/Ward, commit `1b03d00`
**Permission:** used with the author's permission. The source repository had no licence file when these parts were adapted. They are therefore not offered under this repository's Apache License 2.0.

No file was copied whole. The parts below were rewritten for CloudSpartanX, from Ward's ideas, sentence patterns and structure.

| Our file | From Ward (`backend/app/`) | What was taken | What is different here |
| --- | --- | --- | --- |
| `src/cloudspartanx/guard_words.py` | `compiler/templates.py`, `compiler/clarify.py`, `compiler/router.py`, `compiler/targets.py` | Reading a rule by sentence patterns, durations in words, choices for vague words with match counts, telling a question from a rule, looking up named resources | Any word that is not understood gives a question, and so does a wish in the other direction. Other rule types. |
| `src/cloudspartanx/guard_compare.py` | `guardian/conflicts.py`, `simulator/timetravel.py` | Rules that find nothing, the same or part of the same, and trying a rule on old snapshots | What could not be checked is never called useless or solved |
| `src/cloudspartanx/guard_verifier.py`, function `_cases_for_named` | `verifier/fixtures.py` | The "twin" case for a rule about one named resource | Runs on our own proof cases |

Ward's data set, model, login, API, website and price table are not used and not in this repository.
