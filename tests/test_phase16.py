"""Tests for Phase 16: state-to-code map links without exposing state values."""

from __future__ import annotations

from cloudspartanx.state_links import link_snapshot_to_code


def test_link_snapshot_to_code_marks_unmanaged() -> None:
    snap = {
        "resources": [
            {"key": "ec2:1", "aws_id": "i-111"},
            {"key": "ec2:2", "aws_id": "i-222"},
        ]
    }
    links = link_snapshot_to_code(
        snap,
        {"i-111": ("module.app.aws_instance.web", "modules/app/main.tf")},
    )
    assert links[0]["status"] == "in_code"
    assert links[0]["terraform_address"] == "module.app.aws_instance.web"
    assert links[0]["file"] == "modules/app/main.tf"
    assert links[1]["status"] == "not in the code"
    assert links[1]["terraform_address"] is None
