import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from scripts.package_release import ROOT,FILES,build

class PackageTests(unittest.TestCase):
    def test_exact_reproducible_package(self):
        with tempfile.TemporaryDirectory() as d:
            first=Path(d)/"one.zip";second=Path(d)/"two.zip"
            self.assertEqual(build(ROOT,first),build(ROOT,second))
            self.assertEqual(first.read_bytes(),second.read_bytes())
            with ZipFile(first) as z:
                self.assertEqual(z.namelist(),sorted(FILES))
                for name in FILES:
                    self.assertEqual(z.read(name),(ROOT/name).read_bytes())
                    self.assertNotIn("research/",name)
                    self.assertNotIn("data/",name)
