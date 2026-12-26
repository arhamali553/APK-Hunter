"""Lightweight QSyntaxHighlighter for APK Hunter code snippets & XML manifests."""

from __future__ import annotations

import re
from pathlib import Path

from PySide6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat, QTextDocument

from app.core import theme


_EXTENSION_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".php": "php",
    ".phtml": "php",
    ".xml": "xml",
    ".axml": "xml",
    ".html": "xml",
    ".htm": "xml",
    ".svg": "xml",
    ".json": "json",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".smali": "smali",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".env": "config",
    ".ini": "config",
    ".cfg": "config",
    ".conf": "config",
    ".properties": "config",
    ".toml": "config",
    ".gradle": "kotlin",
}

_LANGUAGE_DISPLAY: dict[str, str] = {
    "python": "Python",
    "java": "Java",
    "kotlin": "Kotlin",
    "javascript": "JavaScript/TypeScript",
    "php": "PHP",
    "xml": "XML/HTML",
    "json": "JSON",
    "yaml": "YAML",
    "smali": "Smali",
    "sql": "SQL",
    "shell": "Shell",
    "config": "Config",
    "plain": "Plain Text",
}


def detect_language_from_filename(filename: str | None) -> str:
    """Infer a syntax-highlighting language id from a file name/path."""
    if not filename:
        return "plain"
    name = Path(str(filename).strip()).name.lower()
    if not name:
        return "plain"
    if name == ".env" or name.startswith(".env."):
        return "config"
    if name in ("dockerfile", "makefile"):
        return "shell"
    if name.endswith(".gradle"):
        return "kotlin"
    ext = Path(name).suffix.lower()
    return _EXTENSION_LANGUAGE.get(ext, "plain")


def language_display_name(language: str) -> str:
    """Return human-friendly label for a detected language id."""
    return _LANGUAGE_DISPLAY.get(language, "Plain Text")


def _make_format(
    color: str,
    *,
    bold: bool = False,
    italic: bool = False,
) -> QTextCharFormat:
    fmt = QTextCharFormat()
    fmt.setForeground(QColor(color))
    if bold:
        fmt.setFontWeight(QFont.Weight.Bold)
    if italic:
        fmt.setFontItalic(True)
    return fmt


class CodeSyntaxHighlighter(QSyntaxHighlighter):
    """Regex-based read-only syntax highlighter using APK Hunter dark palette."""

    _MAX_HIGHLIGHT_LINE_LEN = 8000

    def __init__(self, parent: QTextDocument | None = None) -> None:
        super().__init__(parent)
        self._language: str = "plain"
        self._rules: list[tuple[re.Pattern[str], QTextCharFormat, int]] = []
        self._formats = {
            "keyword": _make_format(theme.ACCENT_HOVER, bold=True),
            "type": _make_format("#79C0FF"),
            "string": _make_format("#7EE787"),
            "number": _make_format("#F0883E"),
            "comment": _make_format(theme.GRAY_5, italic=True),
            "tag": _make_format(theme.ACCENT_HOVER, bold=True),
            "attr": _make_format("#79C0FF"),
            "key": _make_format("#79C0FF"),
            "variable": _make_format("#FFA657"),
        }

    @property
    def language(self) -> str:
        return self._language

    def set_language(self, language: str | None) -> None:
        """Set active language and re-highlight the attached document cleanly."""
        normalized = (language or "plain").strip().lower()
        if normalized not in _LANGUAGE_DISPLAY:
            normalized = "plain"
        if normalized == self._language and self._rules:
            return
        self._language = normalized
        self._rules = self._build_rules(normalized)
        self.rehighlight()

    def _build_rules(self, lang: str) -> list[tuple[re.Pattern[str], QTextCharFormat, int]]:
        rules: list[tuple[re.Pattern[str], QTextCharFormat, int]] = []
        f = self._formats

        def add(pattern: str, fmt_key: str, *, flags: int = 0, group: int = 0) -> None:
            rules.append((re.compile(pattern, flags), f[fmt_key], group))

        if lang == "plain":
            return rules

        if lang == "xml":
            add(r"</?[A-Za-z_][\w:.-]*|/?>", "tag")
            add(r"\b[A-Za-z_][\w:.-]*(?=\s*=)", "attr")
            add(r'"[^"\n]*"|\'[^\'\n]*\'', "string")
            add(r"<!--.*?-->", "comment")
            return rules

        if lang == "json":
            add(r'"([^"\\]|\\.)*"(?=\s*:)', "key")
            add(r':\s*("([^"\\]|\\.)*")', "string", group=1)
            add(r"\b(true|false|null)\b", "keyword")
            add(r"\b-?\d+(?:\.\d+)?\b", "number")
            return rules

        if lang == "yaml":
            add(r"^\s*([A-Za-z0-9_.-]+)(?=\s*:)", "key", group=1)
            add(r'"[^"\n]*"|\'[^\'\n]*\'', "string")
            add(r"\b(true|false|yes|no|null)\b", "keyword", flags=re.IGNORECASE)
            add(r"\b\d+(?:\.\d+)?\b", "number")
            add(r"#.*$", "comment")
            return rules

        if lang == "config":
            add(r"^\s*([A-Za-z0-9_.-]+)(?=\s*[=:])", "key", group=1)
            add(r"^\s*\[[^\]]+\]", "tag")
            add(r'"[^"\n]*"|\'[^\'\n]*\'', "string")
            add(r"\b(true|false|on|off)\b", "keyword", flags=re.IGNORECASE)
            add(r"\b\d+(?:\.\d+)?\b", "number")
            add(r"(?:^|\s)(#.*$|;.*$)", "comment", group=1)
            return rules

        if lang == "sql":
            add(
                r"\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|JOIN|LEFT|RIGHT|INNER|"
                r"INTO|VALUES|SET|CREATE|DROP|ALTER|TABLE|AND|OR|NOT|NULL|AS|ORDER|BY|"
                r"GROUP|LIMIT|UNION|ALL|EXEC|EXECUTE)\b",
                "keyword",
                flags=re.IGNORECASE,
            )
            add(r'"[^"\n]*"|\'[^\'\n]*\'', "string")
            add(r"\b\d+(?:\.\d+)?\b", "number")
            add(r"--.*$", "comment")
            return rules

        if lang == "smali":
            add(r"\.(class|super|source|field|method|end|locals|registers|annotation|param|line)\b", "keyword")
            add(r"\b(public|private|protected|static|final|abstract|synthetic|constructor|void)\b", "keyword")
            add(r"\b[vp]\d+\b", "variable")
            add(r"\bL[A-Za-z0-9_/$]+;", "type")
            add(r'"[^"\n]*"', "string")
            add(r"\b0x[0-9a-fA-F]+\b|\b\d+\b", "number")
            add(r"#.*$", "comment")
            return rules

        # Shared imperative language rules: python, java, kotlin, javascript, php, shell
        kw_map = {
            "python": (
                r"\b(False|None|True|and|as|assert|async|await|break|class|continue|"
                r"def|del|elif|else|except|finally|for|from|global|if|import|in|is|"
                r"lambda|nonlocal|not|or|pass|raise|return|try|while|with|yield)\b"
            ),
            "java": (
                r"\b(abstract|boolean|break|byte|case|catch|char|class|const|continue|"
                r"default|do|double|else|enum|extends|false|final|finally|float|for|"
                r"if|implements|import|instanceof|int|interface|long|new|null|package|"
                r"private|protected|public|return|short|static|super|switch|this|"
                r"throw|throws|true|try|void|while)\b"
            ),
            "kotlin": (
                r"\b(abstract|annotation|as|break|by|catch|class|companion|const|"
                r"continue|data|do|else|enum|false|final|finally|for|fun|if|import|"
                r"in|init|interface|internal|is|lateinit|null|object|open|override|"
                r"package|private|protected|public|return|sealed|super|suspend|"
                r"this|throw|true|try|val|var|when|while)\b"
            ),
            "javascript": (
                r"\b(async|await|break|case|catch|class|const|continue|default|delete|"
                r"do|else|export|extends|false|finally|for|from|function|if|import|"
                r"in|instanceof|interface|let|new|null|of|private|public|return|"
                r"static|super|switch|this|throw|true|try|type|typeof|undefined|var|"
                r"void|while|yield)\b"
            ),
            "php": (
                r"\b(abstract|array|as|break|case|catch|class|clone|const|continue|"
                r"default|die|echo|else|elseif|empty|endif|eval|exit|extends|false|"
                r"final|finally|for|foreach|function|global|if|implements|include|"
                r"include_once|instanceof|interface|isset|namespace|new|null|or|"
                r"print|private|protected|public|require|require_once|return|static|"
                r"switch|throw|trait|true|try|unset|use|var|while)\b"
            ),
            "shell": (
                r"\b(case|do|done|elif|else|esac|export|fi|for|function|if|in|local|"
                r"readonly|return|select|set|shift|then|until|while)\b"
            ),
        }

        kw_pat = kw_map.get(lang)
        if kw_pat:
            add(kw_pat, "keyword")

        if lang == "php":
            add(r"\$[A-Za-z_][A-Za-z0-9_]*", "variable")
            add(r"<\?(?:php)?|\?>", "tag")
        elif lang == "shell":
            add(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", "variable")

        add(r"\b\d+(?:\.\d+)?\b|\b0x[0-9a-fA-F]+\b", "number")
        add(r'"([^"\\]|\\.)*"|\'([^\'\\]|\\.)*\'', "string")

        # Comments applied last so keywords/strings inside comments are muted properly
        if lang in ("python", "shell"):
            add(r"#.*$", "comment")
        elif lang == "php":
            add(r"//.*$|#.*$|/\*.*?\*/", "comment")
        else:
            add(r"//.*$|/\*.*?\*/", "comment")

        return rules

    def highlightBlock(self, text: str) -> None:
        if not self._rules or not text:
            return
        if len(text) > self._MAX_HIGHLIGHT_LINE_LEN:
            text = text[:self._MAX_HIGHLIGHT_LINE_LEN]

        for pattern, fmt, group in self._rules:
            for match in pattern.finditer(text):
                start, end = match.span(group)
                if end > start:
                    self.setFormat(start, end - start, fmt)

