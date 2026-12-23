"""Import stock levels from a CSV export."""

import csv
import logging
from pathlib import Path

log = logging.getLogger(__name__)


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def import_stock(path: Path, stock: dict[str, int]) -> int:
    imported = 0
    for row in read_rows(path):
        try:
            stock[row["sku"]] = int(row["quantity"])
        except (KeyError, ValueError) as exc:
            log.warning("skipped row %r: %s", row, exc)
            continue
        imported += 1
    return imported
