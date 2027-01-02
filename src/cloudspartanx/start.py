"""``cloudspartanx start``: a few questions, then the next three commands for this person.

It only reads the answers and prints. It changes nothing and needs no account.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

CLOUDS = ("aws", "azure", "gcp", "none")
_SAMPLE = "demo/terraform"
_SCAN = "cloudspartanx scan --fake --code {code} --snapshot-out snapshot.json"
_WEBSITE = "python tools/try_locally.py"
_ID = {"azure": ("--subscription", "SUBSCRIPTION-ID"), "gcp": ("--project", "PROJECT-ID")}


def _quoted(path: str) -> str:
    return f'"{path}"' if any(c in path for c in " &()[];'") else path


def commands(cloud: str, read_now: bool, code: str, website: bool) -> list[str]:
    """Three commands that fit what this person has."""
    if read_now and cloud == "aws":
        return [
            "cloudspartanx connect new-id",
            "cloudspartanx connect template --trusted-account YOUR-ACCOUNT-ID --out role.yaml",
            "cloudspartanx connect check",
        ]
    if read_now and cloud in _ID:
        flag, value = _ID[cloud]
        return [
            f"cloudspartanx {cloud} connect template",
            f"cloudspartanx {cloud} connect check {flag} {value}",
            f"cloudspartanx scan --{cloud} {flag} {value} --snapshot-out snapshot.json",
        ]
    if code:
        folder = _quoted(code)
        first = [f"cloudspartanx check --old {folder} --new FOLDER-WITH-YOUR-CHANGE"]
        if cloud in ("aws", "none"):
            first = [f"cloudspartanx cost --code {folder}", _SCAN.format(code=folder), *first]
        else:
            first += [f"cloudspartanx {cloud} connect template", "cloudspartanx guard starter"]
        return [*first[:2], _WEBSITE if website else first[2]]
    return [
        _SCAN.format(code=_SAMPLE),
        "cloudspartanx findings --snapshot snapshot.json --data findings",
        _WEBSITE if website else "cloudspartanx guardian --snapshot snapshot.json",
    ]


def talk(ask: Callable[[str], str], say: Callable[[str], None]) -> None:
    """Ask at most four questions. An answer that is not understood counts as "no"."""
    asked = 0

    def question(text: str) -> str:
        nonlocal asked
        asked += 1
        say(f"Question {asked}: {text}")
        try:
            return ask("> ").strip()
        except EOFError:
            return ""

    cloud = question("Which cloud do you use: aws, azure, gcp, or none yet?").lower()
    if cloud not in CLOUDS:
        say("I take that as: none yet.")
        cloud = "none"
    read_now = False
    if cloud != "none":
        read_now = question("Do you want to read your real account now: yes or no?").lower() in (
            "yes",
            "y",
        )
    code = ""
    if not read_now:
        code = question(
            "Where is your Terraform code? Type the folder, or nothing to use the example."
        ).strip("\"' ")
        if code and not Path(code).is_dir():
            say("There is no folder with that name, so the example is used.")
            code = ""
    website = question("Do you want the website, or only the terminal?").lower() == "website"
    say("")
    say("Your next three commands:")
    for number, command in enumerate(commands(cloud, read_now, code, website), 1):
        say(f"  {number}. {command}")
    say("")
    say("Nothing was changed. Run them in the folder of the repository.")
    if not read_now and not code:
        say("They use a simulated AWS account, so you need no account and no key.")
    if website and read_now:
        say(f"For the website on this computer: {_WEBSITE}")
