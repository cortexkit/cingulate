import contextlib
import importlib.util
import io
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_files", ROOT / "scripts/release-files.py")
FILES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FILES)
COMMIT = "0123456789abcdef0123456789abcdef01234567"
OTHER = "f" * 40


def write_sum(path: Path) -> None:
    path.with_name(f"{path.name}.sha256").write_text(f"{FILES.digest(path)}  {path.name}\n")


def build(folder: Path, commit: str = COMMIT) -> Path:
    folder.mkdir()
    for system, program in FILES.PROGRAMS.items():
        path = folder / f"ck-cingulate-{system}.zip"
        with ZipFile(path, "w") as archive:
            archive.writestr(program, f"program built from {commit}")
        write_sum(path)
    return folder


class ReleaseFilesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def assemble(self) -> Path:
        output = self.root / "release-files"
        with contextlib.redirect_stdout(io.StringIO()):
            FILES.assemble(build(self.root / "built"), output, COMMIT)
        return output

    def test_a_release_holds_every_package_the_manifest_the_page_and_causes(self):
        output = self.assemble()
        names = {path.name for path in output.iterdir()}
        zips = {f"ck-cingulate-{system}.zip" for system in FILES.PROGRAMS}
        beside = {"module-cingulate.md", "module-cingulate.md.sha256", "release-manifest.json",
                  "causes-cingulate.json", "causes-cingulate.json.sha256"}
        self.assertEqual(names, zips | {f"{name}.sha256" for name in zips} | beside)
        self.assertEqual((output / FILES.CAUSES).read_bytes(), (ROOT / FILES.CAUSES_SAMPLE).read_bytes())

    def test_a_causes_list_with_the_wrong_checksum_refuses(self):
        output = self.assemble()
        (output / "causes-cingulate.json.sha256").write_text("0" * 64 + "  causes-cingulate.json\n")
        with self.assertRaisesRegex(ValueError, "causes-cingulate.json: the checksum"):
            FILES.check(output, COMMIT)

    def test_an_incomplete_build_or_one_of_another_commit_refuses(self):
        for breakage in ["missing", "extra", "other commit", "sum"]:
            with self.subTest(breakage):
                built = build(self.root / breakage, OTHER if breakage == "other commit" else COMMIT)
                package = built / "ck-cingulate-windows-x64.zip"
                if breakage == "missing":
                    package.unlink()
                elif breakage == "extra":
                    (built / "notes.txt").touch()
                elif breakage == "sum":
                    shutil.copyfile(built / "ck-cingulate-linux-x64.zip", package)
                with self.assertRaises(ValueError):
                    FILES.assemble(built, self.root / f"{breakage} output", COMMIT)

    def test_a_changed_file_refuses(self):
        output = self.assemble()
        for name in ["release-manifest.json", "module-cingulate.md", "causes-cingulate.json"]:
            with self.subTest(name):
                path = output / name
                before = path.read_bytes()
                path.write_bytes(before + b" ")
                # A file with a fitting checksum is still not this commit's file.
                if name != "release-manifest.json":
                    write_sum(path)
                with self.assertRaisesRegex(ValueError, "differs"):
                    FILES.check(output, COMMIT)
                path.write_bytes(before)
                if name != "release-manifest.json":
                    write_sum(path)
        with self.assertRaisesRegex(ValueError, "doesn't name commit"):
            FILES.check(output, OTHER)

    def run_of(self, artifacts, runs):
        def github(path):
            if "/artifacts?" in path:
                query = parse_qs(urlsplit(path).query)
                start = (int(query.get("page", ["1"])[0]) - 1) * 100
                return {"artifacts": artifacts[start:start + 100]}
            return runs[int(path.rsplit("/", 1)[1])]

        with mock.patch.object(FILES, "github", github):
            return FILES.tested_run(COMMIT, "example/repository")

    def test_an_older_build_can_be_the_only_match_or_make_the_release_ambiguous(self):
        def artifact(run, commit):
            return {"expired": False, "workflow_run": {"id": run, "head_sha": commit}}

        success = {"event": "workflow_dispatch", "conclusion": "success", "path": FILES.WORKFLOW}
        artifacts = [artifact(i, OTHER) for i in range(100)] + [artifact(100, COMMIT)]
        runs = {0: success, 100: success}
        self.assertEqual(self.run_of(artifacts, runs), 100)
        artifacts[0] = artifact(0, COMMIT)
        with self.assertRaisesRegex(ValueError, "all made files"):
            self.run_of(artifacts, runs)

    def test_only_one_finished_run_of_this_commit_counts(self):
        def artifact(run, commit=COMMIT, expired=False):
            return {"expired": expired, "workflow_run": {"id": run, "head_sha": commit}}

        def run(event="workflow_dispatch", conclusion="success", path=FILES.WORKFLOW):
            return {"event": event, "conclusion": conclusion, "path": path}

        self.assertEqual(self.run_of([artifact(1)], {1: run()}), 1)
        others = [artifact(1), artifact(2), artifact(3), artifact(4), artifact(5, OTHER)]
        others.append(artifact(6, expired=True))
        runs = {
            1: run(path=f"{FILES.WORKFLOW}@refs/heads/main"),
            2: run(conclusion="failure"),
            3: run(event="push"),
            4: run(path=".github/workflows/ci.yml"),
        }
        self.assertEqual(self.run_of(others, runs), 1)
        with self.assertRaisesRegex(ValueError, "no finished run"):
            self.run_of([artifact(2)], runs)
        with self.assertRaisesRegex(ValueError, "all made files"):
            self.run_of([artifact(1), artifact(7)], {1: run(), 7: run()})


if __name__ == "__main__":
    unittest.main()
