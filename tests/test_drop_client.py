"""Regression tests for the operator-facing drop client.

The Dropper class used to be dedented out of the class body by a bad patch,
leaving every call site with an AttributeError. These tests exercise the
public surface directly so that cannot regress silently.
"""

import os
import shutil
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bugxhunter.client.drop import Dropper, _quote_remote_path


def test_dropper_public_surface():
    d = Dropper()
    for name in ("build", "deliver", "hooks_version", "archive_hash"):
        assert callable(getattr(d, name)), "Dropper.{} is missing".format(name)


def test_quote_remote_path_keeps_tilde_but_quotes_metacharacters():
    assert _quote_remote_path("~") == "~"
    assert _quote_remote_path("~/xbug") == "~/xbug"
    assert ";" in _quote_remote_path("~/xbug;id")  # quoted, not executed locally
    assert _quote_remote_path("/tmp/a b") == "'/tmp/a b'"


def test_build_and_hooks_version_use_isolated_dirs():
    with tempfile.TemporaryDirectory() as tmp:
        package = os.path.join(tmp, "bugxhunter")
        hooks = os.path.join(package, "hooks")
        client = os.path.join(package, "client")
        os.makedirs(hooks)
        os.makedirs(client)
        with open(os.path.join(hooks, "a.js"), "w", encoding="utf-8") as f:
            f.write("// hook\n")
        d = Dropper(client_dir=client, hooks_dir=hooks)
        archive = d.build(dest=os.path.join(tmp, "out"))
        assert os.path.isfile(archive)
        with tarfile.open(archive) as tar:
            names = tar.getnames()
        assert "run.sh" in names
        assert any(name.endswith("bugxhunter/hooks/a.js") for name in names)
        assert len(d.archive_hash(archive)) == 64
        assert len(d.hooks_version()) == 64
        shutil.rmtree(os.path.join(tmp, "out"), ignore_errors=True)


if __name__ == "__main__":
    import sys
    failed = 0
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    for name, fn in tests:
        try:
            fn()
            print("ok   {}".format(name))
        except Exception as exc:
            failed += 1
            print("FAIL {}: {}".format(name, exc))
    print("{} test(s), {} failed".format(len(tests), failed))
    sys.exit(1 if failed else 0)
