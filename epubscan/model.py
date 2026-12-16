"""Modelo de resultados: niveles, hallazgos e informe."""
from dataclasses import dataclass, field
from enum import IntEnum


class Level(IntEnum):
    GREEN = 0
    YELLOW = 1
    RED = 2

    @property
    def emoji(self) -> str:
        return _EMOJI[self]

    @property
    def label(self) -> str:
        return _LABEL[self]


_EMOJI = {Level.GREEN: "🟢", Level.YELLOW: "🟡", Level.RED: "🔴"}
_LABEL = {
    Level.GREEN: "Sin señales de peligro",
    Level.YELLOW: "Revisar",
    Level.RED: "NO ABRIR",
}


@dataclass(frozen=True)
class Finding:
    level: Level
    code: str
    message: str
    path: str | None = None


@dataclass
class Report:
    file: str
    kind: str
    findings: list[Finding]
    origin: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> Level:
        return max((f.level for f in self.findings), default=Level.GREEN)

    def add(self, level: Level, code: str, message: str, path: str | None = None) -> None:
        self.findings.append(Finding(level, code, message, path))
