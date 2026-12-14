from pathlib import Path

HTML_PAGE: str = (Path(__file__).parent / "index.html").read_text(encoding="utf-8")
