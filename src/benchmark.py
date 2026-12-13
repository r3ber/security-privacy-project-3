"""Measure the file-based salary analysis workflow used in the report."""

import argparse
import csv
import multiprocessing
import os
from pathlib import Path
from statistics import mean, stdev
from tempfile import TemporaryDirectory
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
SIZES = (16, 64, 256)
STAGES = ("keygen", "encrypt", "analyze", "decrypt")
REPETITIONS = 5


def measure_stage(directory, scheme, stage, args):
    from data_holder import SCHEMES

    os.chdir(directory)
    operation = getattr(SCHEMES[scheme], stage)
    start = perf_counter_ns()
    result = operation(*args)
    return (perf_counter_ns() - start) / 1_000_000, result


def run_trial(scheme, values, trial):
    ciphertext = "public/salaries.bin"
    manifest = "public/results.json"
    arguments = [(), (values, ciphertext), (ciphertext, manifest), (manifest,)]
    row = {"scheme": scheme, "n": len(values), "trial": trial}
    with TemporaryDirectory() as directory:
        for stage, args in zip(STAGES, arguments, strict=True):
            # A fresh interpreter prevents cached evaluation keys from bypassing file I/O.
            with multiprocessing.get_context("spawn").Pool(1) as pool:
                duration, result = pool.apply(measure_stage, (directory, scheme, stage, args))
            row[f"{stage}_ms"] = duration

    count, total, squares = result
    row["sum"] = total
    row["sum_squares"] = squares
    row["sum_abs_error"] = abs(total - sum(values))
    row["sum_squares_abs_error"] = abs(squares - sum(x * x for x in values))
    if count != len(values) or (scheme != "ckks" and
                                (row["sum_abs_error"] or row["sum_squares_abs_error"])):
        raise ValueError(f"Incorrect decrypted result: {row}")
    return row


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scheme", choices=("bfv", "bgv", "ckks"), default="bfv")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results")
    options = parser.parse_args()
    with (ROOT / "data/salaries.csv").open(newline="", encoding="utf-8") as dataset:
        salaries = [int(row["salary"]) for row in csv.DictReader(dataset)]
    if len(salaries) < max(SIZES):
        raise ValueError("The benchmark requires at least 256 salaries")

    trials = []
    summary = []
    for size in SIZES:
        group = [run_trial(options.scheme, salaries[:size], trial)
                 for trial in range(1, REPETITIONS + 1)]
        trials.extend(group)
        row = {"scheme": options.scheme, "n": size, "trials": len(group)}
        for stage in STAGES:
            times = [trial[f"{stage}_ms"] for trial in group]
            row[f"{stage}_mean_ms"] = mean(times)
            row[f"{stage}_sd_ms"] = stdev(times)
        summary.append(row)
        print(f"Completed {len(group)} trials for {options.scheme.upper()}, N={size}", flush=True)

    options.output_dir.mkdir(parents=True, exist_ok=True)
    write_csv(options.output_dir / f"{options.scheme}_trials.csv", trials)
    write_csv(options.output_dir / f"{options.scheme}_summary.csv", summary)


if __name__ == "__main__":
    main()
