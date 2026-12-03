import fakes
from secretscanner.entropy import is_high_entropy, shannon_entropy
from secretscanner.scanner import Scanner, ScanOptions, mask


def test_shannon_entropy():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert round(shannon_entropy("ab"), 2) == 1.0
    assert shannon_entropy(fakes.AWS_SECRET) > 4.0


def test_high_entropy_detection():
    assert is_high_entropy(fakes.AWS_SECRET)
    assert not is_high_entropy("this_is_just_a_long_identifier_name")
    assert not is_high_entropy("short")


def test_entropy_mode_is_opt_in():
    line = 'value = "Zx8Qp2Lm7Vn4Rt6Ws1Yk9Hb3Jd5Fg0"'
    assert Scanner().scan_text(line, "a.py") == []
    found = Scanner(ScanOptions(entropy=True)).scan_text(line, "a.py")
    assert [f.rule_id for f in found] == ["high-entropy-string"]


def test_mask():
    assert mask("short") == "*****"
    masked = mask(fakes.GITHUB_TOKEN)
    assert masked.startswith("ghp_") and masked.endswith(fakes.GITHUB_TOKEN[-4:])
    assert fakes.GITHUB_TOKEN[8:-8] not in masked


def test_to_dict_masks_secret_by_default():
    finding = Scanner().scan_text(f"t = '{fakes.GITHUB_TOKEN}'", "a.py")[0]
    assert fakes.GITHUB_TOKEN not in str(finding.to_dict())
    assert fakes.GITHUB_TOKEN in str(finding.to_dict(show_secret=True))


def test_scan_directory_skips_binary_and_excluded(tmp_path):
    (tmp_path / "config.py").write_text(f"TOKEN = '{fakes.GITHUB_TOKEN}'\n")
    (tmp_path / "image.png").write_bytes(b"\x89PNG\x00\x00" + fakes.GITHUB_TOKEN.encode())
    (tmp_path / "data.bin").write_bytes(b"\x00\x01" + fakes.GITHUB_TOKEN.encode())
    nm = tmp_path / "node_modules" / "lib"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text(f"var t = '{fakes.GITHUB_TOKEN}'")

    findings = Scanner().scan_path(tmp_path)
    assert [f.file for f in findings] == ["config.py"]


def test_ignore_patterns(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "fixture.py").write_text(f"T = '{fakes.GITHUB_TOKEN}'")
    (tmp_path / "app.py").write_text(f"T = '{fakes.GITHUB_TOKEN}'")
    scanner = Scanner(ScanOptions(ignore_patterns=["tests/*"]))
    assert [f.file for f in scanner.scan_path(tmp_path)] == ["app.py"]


def test_baseline_suppresses_known_findings():
    text = f"T = '{fakes.GITHUB_TOKEN}'"
    fingerprint = Scanner().scan_text(text, "a.py")[0].fingerprint
    assert Scanner(ScanOptions(baseline={fingerprint})).scan_text(text, "a.py") == []
    assert len(Scanner(ScanOptions(baseline={fingerprint})).scan_text(text, "b.py")) == 1
