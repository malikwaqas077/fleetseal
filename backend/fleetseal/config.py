from __future__ import annotations

from datetime import date
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FLEETSEAL_", env_file=None, extra="ignore")

    base_path: str = "/fleetseal"
    frontend_dist: Path = ROOT / "frontend" / "dist"
    results_dir: Path = ROOT / "backend" / "results"
    data_dir: Path = Path(__file__).resolve().parent / "data"
    var_dir: Path = ROOT / "backend" / "var"
    # A fixed "today" keeps the sample fleet, tests and screenshots consistent.
    as_of: date = date(2027, 1, 4)
    secure_cookies: bool = False
    session_hours: int = 8
    workspace_hours: int = 12
    max_workspaces: int = 150
    log_level: str = "INFO"


settings = Settings()
