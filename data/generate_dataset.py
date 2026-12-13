import csv
import random
from pathlib import Path


def main():
    generator = random.Random(42)
    dataset_path = Path(__file__).with_name("salaries.csv")
    with dataset_path.open("w", newline="", encoding="utf-8") as dataset_file:
        writer = csv.writer(dataset_file, lineterminator="\n")
        writer.writerow(["salary"])
        for _ in range(256):
            salary = generator.randint(10, 30)
            writer.writerow([salary])


if __name__ == "__main__":
    main()
