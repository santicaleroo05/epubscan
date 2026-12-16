"""Límites de seguridad por defecto del análisis."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Limits:
    max_entry_bytes: int = 200 * 2**20
    max_total_bytes: int = 2**30
    max_ratio: int = 100
    ratio_min_bytes: int = 10 * 2**20
    max_entries: int = 20_000
    timeout_s: int = 30
    chunk: int = 64 * 2**10
