import re
from collections import Counter
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "crates/cingulate-vectors"
# A test's attribute, any others below it, and the function's name.
TEST = re.compile(r"^#\[(?:tokio::)?test\b[^\n]*\n((?:#\[[^\n]*\n)*)(?:async )?fn (\w+)\(", re.M)


def in_the_script() -> list[str]:
    script = (ROOT / "scripts/check-vectors.sh").read_text(encoding="utf-8")
    names, _ = script.split("for example in \\\n", 1)[1].split("; do", 1)
    return names.replace("\\", " ").split()


def compared_by_tests() -> list[list[str]]:
    text = (ROOT / "scripts/samples-compared-by-tests.txt").read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    return [line.split() for line in lines]


class SampleGeneratorTests(unittest.TestCase):
    def test_every_generator_stands_in_exactly_one_list(self):
        generators = {path.stem for path in VECTORS.glob("examples/generate_*.rs")}
        self.assertTrue(generators)
        listed = Counter(in_the_script())
        listed.update({generator for generator, _, _ in compared_by_tests()})
        self.assertEqual({name for name, count in listed.items() if count > 1}, set())
        self.assertEqual(set(listed), generators)

    def test_the_named_tests_exist_and_run(self):
        self.assertTrue(compared_by_tests())
        for generator, file, name in compared_by_tests():
            with self.subTest(generator=generator, test=name):
                source = (VECTORS / "tests" / file).read_text(encoding="utf-8")
                tests = {found: others for others, found in TEST.findall(source)}
                self.assertIn(name, tests)
                self.assertNotIn("ignore", tests[name])


if __name__ == "__main__":
    unittest.main()
