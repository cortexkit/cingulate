"""The released program must wait for the disk after each commit, as SQLite does by default.

CI builds SQLite without that wait for the tests, through `LIBSQLITE3_FLAGS`. Nothing
that builds a release may set the variable, and our code relies on SQLite's default.
"""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ReleaseFlushTest(unittest.TestCase):
    def test_only_the_tests_build_sqlite_without_the_wait(self):
        name = "LIBSQLITE3_FLAGS"
        self.assertIn(name, (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        # Cargo would pass a variable from its configuration to every build.
        for path in (".github/workflows/release.yml", ".cargo/config.toml", "Cargo.toml"):
            self.assertNotIn(name, (ROOT / path).read_text(encoding="utf-8"), path)

    def test_our_code_leaves_the_setting_to_sqlite(self):
        sources = sorted(ROOT.glob("crates/*/src/**/*.rs")) + sorted(
            ROOT.glob("crates/*/migrations/*.sql")
        )
        self.assertGreater(len(sources), 100)
        for path in sources:
            words = path.read_text(encoding="utf-8").lower().replace('"', " ").split()
            self.assertNotIn("synchronous", words, path)


if __name__ == "__main__":
    unittest.main()
