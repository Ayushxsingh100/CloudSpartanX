"""Second day, phase G: ready for version 1.0. No real cloud and no account are used."""

import io
import re
import shlex
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _commands(text):
    """The numbered commands at the end of `start`."""
    return re.findall(r"(?m)^  [123]\. (.+)$", text)


def test_G_01_start_asks_at_most_five_questions_and_shows_three_commands(
    csx, monkeypatch, tmp_path
):
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.delenv(name)  # no account

    def start(*answers):
        monkeypatch.setattr("sys.stdin", io.StringIO("".join(f"{a}\n" for a in answers)))
        before = sorted(p.as_posix() for p in tmp_path.rglob("*"))
        code, text = csx("start")
        assert code == 0, text
        assert sorted(p.as_posix() for p in tmp_path.rglob("*")) == before  # changes nothing
        assert 1 <= len(re.findall(r"(?m)^Question \d", text)) <= 5, text
        assert len(_commands(text)) == 3, text
        return _commands(text)

    (tmp_path / "my code").mkdir()
    # Someone who only looks, someone with code, someone with an Azure and a Google account.
    looking = start("none", "", "terminal")
    coding = start("aws", "no", "my code", "terminal")
    azure = start("azure", "yes", "", "website")
    google = start("gcp", "yes", "", "terminal")
    assert any('"my code"' in c for c in coding), coding
    assert azure[0].startswith("cloudspartanx azure connect template")
    assert "--subscription" in azure[1] and "scan --azure" in azure[2]
    assert "gcp connect template" in google[0] and "--project" in google[1]
    assert "my code" not in " ".join(looking) and looking != coding != azure != google
    # Nothing typed at all, and a word that is no answer: it still ends with commands.
    assert start() == looking
    assert start("what?", "what?", "what?") == looking
    # The three commands for a person who only looks really run, in the folder of the repository.
    shutil.copytree(ROOT / "demo" / "terraform", tmp_path / "demo" / "terraform")
    for command in looking:
        words = shlex.split(command)
        assert words[0] == "cloudspartanx", command
        code, text = csx(*words[1:])
        assert code == 0, (command, text)
    # With a website wish the last command starts the product on this computer.
    assert start("none", "", "website")[2] == "python tools/try_locally.py"
    assert (ROOT / "tools" / "try_locally.py").is_file()
