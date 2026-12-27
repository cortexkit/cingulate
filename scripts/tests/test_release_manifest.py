import importlib.util
import json
from pathlib import Path
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_manifest", ROOT / "scripts/release-manifest.py")
MANIFEST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MANIFEST)


class ReleaseManifestTests(unittest.TestCase):
    def test_missing_and_malformed_floors_refuse(self):
        for declaration in ["", 'requires_core = "v0.21.6"', 'requires_core = "0.21"',
                            'requires_core = "0.21.6\nINJECT"', 'requires_core = 216',
                            'requires_core = "0.21.6"\nrequires_core = "0.21.7"']:
            with self.subTest(declaration=declaration), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "Cargo.toml"
                path.write_text("[workspace.metadata.release]\n" + declaration, encoding="utf-8")
                with self.assertRaises(ValueError):
                    MANIFEST.read_required_core(path)

    def test_plain_version_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Cargo.toml"
            path.write_text('[workspace.metadata.release]\nrequires_core = "9.8.7"\n', encoding="utf-8")
            self.assertEqual(MANIFEST.read_required_core(path), "9.8.7")

    def test_manifest_names_the_schema_the_module_migrates_to(self):
        # The store applies the migrations its source includes, so the manifest
        # must know all of them, not just the files in the folder.
        source = (ROOT / "crates/cingulate-store/src/lib.rs").read_text(encoding="utf-8")
        applied = re.findall(r'include_str!\("\.\./migrations/(\d{3})_', source)
        self.assertEqual(json.loads(MANIFEST.manifest(ROOT)), {
            "requires_core": "0.25.37",
            "stores": {"store.db": 44},
            "restore": {"how": "command"},
        })
        self.assertEqual(len(applied), int(applied[-1]))
        files = len(list((ROOT / MANIFEST.MIGRATIONS).glob("*.sql")))
        self.assertEqual(files, int(applied[-1]))

    def test_the_format_changes_only_when_older_programs_cannot_go_on(self):
        go_on = MANIFEST.CAN_GO_ON
        raises = "UPDATE store_floor SET step={};"
        for texts, expected in [
            ([], 44),
            ([go_on], 44),
            ([raises.format(45)], 45),
            ([raises.format(45), go_on], 45),
            ([go_on, raises.format(46)], 46),
            (["SELECT 1;"], None),
            ([raises.format(44)], None),
            ([raises.format(45) + "\n" + go_on], None),
        ]:
            with self.subTest(texts=texts), tempfile.TemporaryDirectory() as directory:
                for number in range(1, 45):
                    (Path(directory) / f"{number:03}_step.sql").touch()
                for number, text in enumerate(texts, 45):
                    (Path(directory) / f"{number:03}_step.sql").write_text(text, encoding="utf-8")
                if expected is None:
                    with self.assertRaises(ValueError):
                        MANIFEST.read_store_format(Path(directory))
                else:
                    self.assertEqual(MANIFEST.read_store_format(Path(directory)), expected)

    def test_unusual_migration_folders_refuse(self):
        for names in [[], ["002_b.sql"], ["001_a.sql", "003_c.sql"],
                      ["001_a.sql", "001_b.sql"], ["001_a.sql", "notes.sql"]]:
            with self.subTest(names=names), tempfile.TemporaryDirectory() as directory:
                for name in names:
                    (Path(directory) / name).touch()
                with self.assertRaises(ValueError):
                    MANIFEST.read_store_format(Path(directory))


if __name__ == "__main__":
    unittest.main()
