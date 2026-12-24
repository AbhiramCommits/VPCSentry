"""Generated files must not contain paths from the machine that made them."""
import re
import subprocess

import pytest

from tools.common import EVIDENCE, ROOT, repo_path

HOME_PATH = re.compile(r"/(?:Users|home)/[^/\s\"]+/")
TEXT = (".json", ".md", ".txt", ".xml", ".nmap", ".ndjson")


def committed_text_files() -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "evidence", "reports", "detection"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    return [name for name in listed.stdout.splitlines() if name.endswith(TEXT)]


def test_repo_path_is_relative_inside_the_repo_and_a_name_outside(tmp_path):
    assert repo_path(EVIDENCE / "pcaps" / "attack.pcap") == "evidence/pcaps/attack.pcap"
    assert repo_path(tmp_path / "other.pcap") == "other.pcap"


@pytest.mark.parametrize("name", committed_text_files())
def test_committed_file_has_no_home_directory_path(name):
    assert not HOME_PATH.search((ROOT / name).read_text(encoding="utf-8", errors="replace"))
