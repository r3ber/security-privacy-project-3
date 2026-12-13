"""Run with venv/bin/python tests/test_bgv.py from the repository root."""

import ast
import csv
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import unittest
from fractions import Fraction


ROOT = Path(__file__).resolve().parents[1]


def run_role(directory, code, *arguments):
    result = subprocess.run(
        [sys.executable, "-B", "-c", code, *arguments],
        cwd=directory,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "OMP_NUM_THREADS": "1"},
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    return result.stdout


class BGVIntegrationTest(unittest.TestCase):
    def test_public_file_round_trip(self):
        with (ROOT / "data/salaries.csv").open(newline="") as dataset:
            salaries = [int(row["salary"]) for row in csv.DictReader(dataset)]
        cases = [
            ("first 16", salaries[:16], 271),
            ("first 64", salaries[:64], 1215),
            ("first 256", salaries[:256], 5088),
            ("maximum", [30] * 256, 7680),
            ("example", [12, 15, 18, 21], 66),
            ("partial batch", [10, 20, 30], 60),
            ("one salary", [23], 23),
        ]
        with tempfile.TemporaryDirectory() as workdir:
            holder = Path(workdir) / "holder"
            holder.mkdir()
            run_role(holder, "import data_holder; data_holder.keygen('bgv')")
            for label, values, reference_sum in cases:
                with self.subTest(case=label):
                    analyzer = Path(workdir) / label
                    analyzer.mkdir()
                    run_role(
                        holder,
                        "import data_holder, json, sys; "
                        "data_holder.encrypt(json.loads(sys.argv[1]), 'public/input.bin', 'bgv')",
                        json.dumps(values),
                    )
                    for name in ("context.bin", "mult_keys.bin", "sum_keys.bin", "input.bin", "input.bin.json"):
                        shutil.copyfile(holder / "public" / name, analyzer / name)
                    run_role(
                        analyzer,
                        "import data_analyzer; data_analyzer.analyze('input.bin', 'result.json', 'bgv')",
                    )
                    manifest = json.loads((analyzer / "result.json").read_text())
                    self.assertEqual(set(manifest), {"n", "sum", "sum_squares"})
                    for name in ("result.json", manifest["sum"], manifest["sum_squares"]):
                        shutil.copyfile(analyzer / name, holder / "public" / name)
                    output = run_role(holder, "import data_holder; data_holder.decrypt('public/result.json', 'bgv')")
                    count, total, squares = ast.literal_eval(output.strip())
                    self.assertTrue(all(type(value) is int for value in (count, total, squares)))
                    self.assertEqual(count, len(values))
                    self.assertEqual(total, reference_sum)
                    self.assertEqual(total, sum(values))
                    self.assertEqual(squares, sum(value**2 for value in values))
                    mean = Fraction(total, count)
                    self.assertEqual(mean, statistics.mean(map(Fraction, values)))
                    variance = Fraction(squares, count) - mean**2
                    self.assertEqual(variance, statistics.pvariance(map(Fraction, values)))


if __name__ == "__main__":
    unittest.main()
