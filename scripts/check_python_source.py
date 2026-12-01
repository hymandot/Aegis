import ast
import tokenize
from pathlib import Path

paths = sorted(Path("python").rglob("*.py")) + sorted(Path("scripts").glob("*.py"))
errors = []
for path in paths:
    with tokenize.open(path) as source:
        text = source.read()
    if not text.endswith("\n"):
        errors.append(f"{path}: missing final newline")
    for number, line in enumerate(text.splitlines(), start=1):
        if line != line.rstrip():
            errors.append(f"{path}:{number}: trailing whitespace")
    for node in ast.walk(ast.parse(text, filename=str(path))):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and ast.get_docstring(node) is not None
        ):
            errors.append(f"{path}:{getattr(node, 'lineno', 1)}: docstrings are prohibited")
    with path.open("rb") as source:
        for token in tokenize.tokenize(source.readline):
            if token.type == tokenize.COMMENT:
                errors.append(f"{path}:{token.start[0]}: comments are prohibited")
if errors:
    raise SystemExit("\n".join(errors))
