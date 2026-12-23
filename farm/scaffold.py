"""Create per-service analysis and exploit plugin from the tracked templates."""

from __future__ import annotations

from pathlib import Path

from .config import WORKSPACE, slugify

TEMPLATE_DIR = WORKSPACE / "exploits" / "_template"


def _write_once(path: Path, content: str, *, force: bool) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not force:
        return "exists"
    path.write_text(content, encoding="utf-8")
    return "written"


def scaffold_service(name: str, *, acs_name: str | None = None, port: int | None = None, force: bool = False) -> dict[str, str]:
    slug = slugify(name)
    if not slug or slug == "_template":
        raise ValueError("invalid service name")
    acs_name = acs_name or name
    status: dict[str, str] = {}

    service_dir = WORKSPACE / "services" / slug
    service_readme = service_dir / "README.md"
    status["service_dir"] = _write_once(
        service_readme,
        f"# {slug} — исходники сервиса\n\n"
        "Положи сюда исходники сервиса (распакованный архив) в `source/`.\n"
        "Не меняй исходники без причины; если патчишь локальную копию для фикса — делай отдельно и фиксируй в анализе.\n\n"
        "- `source/` — код, docker-compose, Dockerfile, README/условия\n"
        "- анализ: `analyses/" + slug + ".md`\n"
        "- эксплойт: `exploits/" + slug + "/`\n",
        force=force,
    )
    (service_dir / "source").mkdir(parents=True, exist_ok=True)

    plugin_dir = WORKSPACE / "exploits" / slug
    plugin_dir.mkdir(parents=True, exist_ok=True)
    replacements = {
        "__SERVICE__": slug,
        "__ACS_NAME__": acs_name,
        "__PORT_YAML__": "null" if port is None else str(int(port)),
    }
    ## actual manifest replacement is done first because placeholder is different
    manifest_src = (TEMPLATE_DIR / "manifest.yaml").read_text(encoding="utf-8")
    manifest = manifest_src
    manifest = manifest.replace("__SERVICE__", slug).replace("__ACS_NAME__", acs_name).replace("__PORT_YAML__", "null" if port is None else str(int(port)))
    status["manifest"] = _write_once(plugin_dir / "manifest.yaml", manifest, force=force)
    for fname in ("exploit.py", "seed_test.py", "README.md"):
        src = (TEMPLATE_DIR / fname).read_text(encoding="utf-8")
        for old, new in replacements.items():
            src = src.replace(old, new)
        status[fname] = _write_once(plugin_dir / fname, src, force=force)
    init_path = plugin_dir / "__init__.py"
    status["__init__.py"] = _write_once(init_path, f'"""Exploit plugin for {slug}."""\n', force=force)

    analysis_template = WORKSPACE / "analyses" / "_TEMPLATE.md"
    analysis_path = WORKSPACE / "analyses" / f"{slug}.md"
    if analysis_template.exists():
        analysis = analysis_template.read_text(encoding="utf-8")
        analysis = analysis.replace("{{SERVICE}}", slug).replace("{{ACS_NAME}}", acs_name).replace("{{PORT}}", str(port) if port else "unknown")
        status["analysis"] = _write_once(analysis_path, analysis, force=force)
    else:
        status["analysis"] = "template missing"
    return {k: str(v) for k, v in status.items()}
