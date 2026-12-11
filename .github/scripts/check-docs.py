"""Check repository-relative documentation links and bundle references."""

import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
from urllib.parse import unquote, urlsplit


MARKDOWN = {".md", ".mdx", ".markdown"}
DOC_ROOTS = {"docs", "diagrams"}
FENCES = re.compile(r"(?ms)^[ \t]*(?P<fence>`{3,}|~{3,})[^\n]*\n.*?(?:^[ \t]*(?P=fence)[ \t]*$|\Z)")
CODE_SPAN = re.compile(r"(`+)[^`\n]+\1")
INLINE_LINK = re.compile(r"\]\(\s*(?:<([^>\n]+)>|((?:\\[ ()]|[^()\s])+))(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE = re.compile(r"(?m)^ {0,3}\[(?!\^)[^\]\n]+\]:[ \t]*(?:<([^>\n]+)>|([^\s]+))")


def documentation(path):
    return (
        (len(path.parts) == 1 and path.suffix.lower() in MARKDOWN)
        or path.parts[0] in DOC_ROOTS
        or path.parts[:2] == (".agents", "plans")
    )


def markdown_links(content):
    text = CODE_SPAN.sub("", FENCES.sub("", content))
    for pattern in (INLINE_LINK, REFERENCE):
        for match in pattern.finditer(text):
            raw = match[1] or match[2]
            yield re.sub(r"\\([ ()])", r"\1", raw)


def relative_target(document, destination):
    url = urlsplit(destination)
    if url.scheme or url.netloc or not url.path or url.path.startswith("/"):
        return None
    return PurePosixPath(posixpath.normpath(posixpath.join(document.parent.as_posix(), unquote(url.path))))


def main():
    entries = subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")
    files = {PurePosixPath(os.fsdecode(entry)) for entry in entries if entry}
    targets = files | {parent for path in files for parent in path.parents}
    problems = []
    pages = bundles = 0
    for document in sorted(path for path in files if documentation(path)):
        path = Path(document)
        if path.is_symlink():
            continue
        try:
            if path.suffix.lower() in MARKDOWN:
                pages += 1
                links = markdown_links(path.read_text(encoding="utf-8"))
                for destination in links:
                    target = relative_target(document, destination)
                    if target is not None and target not in targets:
                        problems.append(f"{document}: missing local link {destination}")
            elif path.name == "bundle.json":
                bundles += 1
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("bundle must be a JSON object")
                for name in ("inputs", "artifacts"):
                    destinations = data.get(name, [])
                    if not isinstance(destinations, list) or any(
                        not isinstance(url, str) or not url.strip() for url in destinations
                    ):
                        raise ValueError(f"{name} must contain nonempty reference strings")
                    for destination in destinations:
                        target = relative_target(document, destination)
                        if target is not None and target not in targets:
                            problems.append(f"{document}: missing {name} reference {destination}")
        except (OSError, ValueError) as error:
            problems.append(f"{document}: {error}")

    print(f"Checked {pages} Markdown files and {bundles} documentation bundles.")
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
