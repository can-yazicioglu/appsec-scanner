import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from appsec.cli import main
from appsec.exporter import export_scan
from appsec.models import normalize_finding
from appsec.repository import Repository
from appsec.sast import (
    SOURCE_LANGUAGES,
    c_patterns,
    javascript_patterns,
    javascript_spans,
    python_patterns,
    run_source_scan,
)


def test_python_js_rules_suspected_and_source_relative(tmp_path):
    with Repository(tmp_path / "store.db") as repo:
        sid = run_source_scan("tests/fixtures/source", repo)
        results = repo.list_findings(sid)
        assert repo.get_scan(sid)["status"] == "completed"
        assert len(results) == 6
        assert {r["location"]["pattern_id"] for r in results} == {
            "eval",
            "sql-construction",
            "hardcoded-secret",
        }
        assert all(r["confidence"] == "suspected" for r in results)
        assert {r["location"]["file_path"] for r in results} == {"insecure.py", "insecure.js"}
        text = json.dumps(export_scan(repo, sid))
        assert "fixture-only-not-a-real" not in text
        assert all(
            r["location"]["url"] is None and r["evidence"]["verification"]["executed"] is False
            for r in results
        )
        wrong = {**results[0], "confidence": "confirmed"}
        with pytest.raises(ValueError, match="SAST findings must remain suspected"):
            normalize_finding(wrong)
    assert b"fixture-only-not-a-real" not in (tmp_path / "store.db").read_bytes()


def test_never_executes_and_skips_symlink_escape(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    side_effect = tmp_path / "executed"
    (source / "side_effect.py").write_text(
        f"from pathlib import Path\nPath({str(side_effect)!r}).touch()\neval('1')\n"
    )
    outside = tmp_path / "outside.py"
    outside.write_text("eval(input())")
    (source / "escape.py").symlink_to(outside)
    with Repository(":memory:") as repo:
        sid = run_source_scan(source, repo)
        assert repo.get_scan(sid)["status"] == "partial"
        assert len(repo.list_findings(sid)) == 1
    assert not side_effect.exists()


def test_parse_errors_and_bounds_are_not_clean(tmp_path):
    (tmp_path / "broken.py").write_text('password = "sensitive-syntax-error')
    with Repository(":memory:") as repo:
        sid = run_source_scan(tmp_path, repo)
        assert repo.get_scan(sid)["status"] == "failed"
        assert repo.get_scan(sid)["errors"] == [
            "Cannot analyze broken.py: SyntaxError; source detail withheld."
        ]
        assert "sensitive-syntax-error" not in json.dumps(export_scan(repo, sid))
        sid = run_source_scan(tmp_path, repo, max_file_bytes=2)
        assert repo.get_scan(sid)["status"] == "partial"


def test_multiline_and_same_line_secrets_are_fully_masked(tmp_path):
    (tmp_path / "secrets.py").write_text(
        'API_KEY = """first-private-segment\nsecond-private-segment"""\neval(user); password="third-private-segment"\n'
    )
    (tmp_path / "secrets.js").write_text(
        'const apiKey = `fourth-private-segment\nfifth-private-segment`;\neval(user); const password="sixth-private-segment";'
    )
    with Repository(":memory:") as repo:
        sid = run_source_scan(tmp_path, repo)
        assert repo.get_scan(sid)["status"] == "completed"
        assert len(repo.list_findings(sid)) == 6
        assert "private-segment" not in json.dumps(export_scan(repo, sid))


def test_js_comments_and_literal_eval_are_not_calls():
    assert not javascript_patterns('// eval(input)\nconst note = "eval(input)";\n/* eval(input) */')
    rules = javascript_patterns("const query = `SELECT * FROM items WHERE id=${user}`;")
    assert (1, "sql-construction") in rules


def test_evidence_masking_stays_linear_for_many_literals(tmp_path):
    (tmp_path / "table.js").write_text(
        "const t = [" + '"",' * 300_000 + "];\neval(user);\n", encoding="utf-8"
    )
    started = time.perf_counter()
    with Repository(":memory:") as repo:
        sid = run_source_scan(tmp_path, repo)
        assert repo.get_scan(sid)["status"] == "completed"
        assert [r["evidence"]["source"] for r in repo.list_findings(sid)] == ["eval(user);"]
    assert time.perf_counter() - started < 10


def test_python_js_evidence_matches_published_sample():
    sample = json.loads(Path("examples/sample-fixture-sast.json").read_text(encoding="utf-8"))
    with Repository(":memory:") as repo:
        results = repo.list_findings(run_source_scan("tests/fixtures/source", repo))

    def by_location(findings):
        return {
            (f["location"]["file_path"], f["location"]["line"], f["location"]["pattern_id"]): f["evidence"]
            for f in findings
        }

    assert by_location(results) == by_location(sample["findings"])


# str.splitlines() ends a line at each of these, but the Python and JavaScript rules do not.
LINE_SEPARATORS = "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"


def test_python_js_evidence_quotes_the_reported_line_with_its_masks(tmp_path):
    for index, separator in enumerate(LINE_SEPARATORS):
        (tmp_path / f"comment{index}.py").write_text(
            f'# note{separator}more\napi_key = "first-{index}-0123456789abcdef-private-segment"\n'
            'token = "second-private-segment"\n',
            encoding="utf-8",
        )
        (tmp_path / f"docstring{index}.py").write_text(
            f'"""Notes{separator}more notes."""\npassword = "third-private-segment"\nquery = "SELECT " + user\n',
            encoding="utf-8",
        )
        (tmp_path / f"code{index}.js").write_text(
            f'const a = 1;{separator}const b = 2;\nconst password = "fourth-private-segment";\neval(input);\n',
            encoding="utf-8",
        )
    (tmp_path / "pagebreak.py").write_text(
        'import os\n\x0c\napi_key = "fifth-0123456789abcdef-private-segment"\ntoken = "sixth-private-segment"\n',
        encoding="utf-8",
    )
    (tmp_path / "endings.py").write_bytes(
        b'a = 1  # note\rpassword = "seventh-private-segment"\r\neval(user)  # done\rquery = "SELECT " + user\n'
    )
    (tmp_path / "endings.js").write_bytes(b'const a = "\xe2\x80\xa8";\r\neval(input);\r\n')
    # A lone CR ends a Python line, also inside a string, but not a line of the JavaScript rules.
    (tmp_path / "literal.py").write_bytes(b'eval("""a\r\nb\rc""")\r\npassword = "eighth-private-segment"\r\n')
    (tmp_path / "carriage.js").write_bytes(
        b'const a = 1;\rconst password = "ninth-private-segment";\neval(input);\n'
    )
    expected = {
        ("pagebreak.py", 3): 'api_key = "[REDACTED]"',
        ("pagebreak.py", 4): 'token = "[REDACTED]"',
        ("endings.py", 2): 'password = "[REDACTED]"',
        ("endings.py", 3): 'eval(user)  "[REDACTED]"',
        ("endings.py", 4): 'query = "[REDACTED]" + user',
        ("endings.js", 2): "eval(input);",
        ("literal.py", 1): 'eval("[REDACTED]"',
        ("literal.py", 4): 'password = "[REDACTED]"',
        ("carriage.js", 1): 'const a = 1;\rconst password = "[REDACTED]";',
        ("carriage.js", 2): "eval(input);",
    }
    for index in range(len(LINE_SEPARATORS)):
        expected[(f"comment{index}.py", 2)] = 'api_key = "[REDACTED]"'
        expected[(f"comment{index}.py", 3)] = 'token = "[REDACTED]"'
        expected[(f"docstring{index}.py", 2)] = 'password = "[REDACTED]"'
        expected[(f"docstring{index}.py", 3)] = 'query = "[REDACTED]" + user'
        expected[(f"code{index}.js", 2)] = 'const password = "[REDACTED]";'
        expected[(f"code{index}.js", 3)] = "eval(input);"
    with Repository(tmp_path / "store.db") as repo:
        sid = run_source_scan(tmp_path, repo)
        assert repo.get_scan(sid)["status"] == "completed"
        assert evidence(repo.list_findings(sid)) == expected
        assert "private-segment" not in json.dumps(export_scan(repo, sid))
    assert b"private-segment" not in (tmp_path / "store.db").read_bytes()


def test_js_regular_expressions_keep_later_literals_masked(tmp_path):
    # A quote, slash or star inside a regular expression literal opens no string or
    # comment. Read as one, it moved the masks and put secrets into the evidence.
    (tmp_path / "escape.js").write_text(
        "function escapeAttribute(text) {\n"
        "  return text.replace(/\"/g, '&quot;').replace(/'/g, '&#39;');\n"
        "}\n"
        'const apiKey = "first-0123456789abcdef-private-segment";\n'
        'const query = "SELECT name FROM users WHERE id = " + id;\n'
        "eval(input);\n",
        encoding="utf-8",
    )
    (tmp_path / "patterns.js").write_text(
        "const quote = /'/; const password = 'second-private-segment';\n"
        'const slash = /[/\'"`]/u, token = "third-private-segment";\n'
        "if (ready) /\\/*'/.test(path) && eval(path);\n"
        "const ratio = total / count; const secret = 'fourth-private-segment' + ratio / 2;\n"
        "const url = /https?:\\/\\//; eval(url);\n",
        encoding="utf-8",
    )
    with Repository(tmp_path / "store.db") as repo:
        sid = run_source_scan(tmp_path, repo)
        assert repo.get_scan(sid)["status"] == "completed"
        results = repo.list_findings(sid)
        assert locations(results) == [
            ("escape.js", 4, "hardcoded-secret"),
            ("escape.js", 5, "sql-construction"),
            ("escape.js", 6, "eval"),
            ("patterns.js", 1, "hardcoded-secret"),
            ("patterns.js", 2, "hardcoded-secret"),
            ("patterns.js", 3, "eval"),
            ("patterns.js", 4, "hardcoded-secret"),
            ("patterns.js", 5, "eval"),
        ]
        assert evidence(results) == {
            ("escape.js", 4): 'const apiKey = "[REDACTED]";',
            ("escape.js", 5): 'const query = "[REDACTED]" + id;',
            ("escape.js", 6): "eval(input);",
            ("patterns.js", 1): 'const quote = "[REDACTED]"; const password = "[REDACTED]";',
            ("patterns.js", 2): 'const slash = "[REDACTED]", token = "[REDACTED]";',
            ("patterns.js", 3): 'if (ready) "[REDACTED]".test(path) && eval(path);',
            ("patterns.js", 4): 'const ratio = total / count; const secret = "[REDACTED]" + ratio / 2;',
            ("patterns.js", 5): 'const url = "[REDACTED]"; eval(url);',
        }
        assert "private-segment" not in json.dumps(export_scan(repo, sid))
    assert b"private-segment" not in (tmp_path / "store.db").read_bytes()


def test_js_spans_tell_regular_expressions_from_division():
    def literals(text):
        return [(kind, text[start:end]) for start, end, kind in sorted(javascript_spans(text))]

    # A "/" divides after a value: a name or number that is not a keyword before an
    # expression, a literal, ")", "]", a postfix ++ or --, or the "}" of an object
    # literal or of a function or class expression.
    for text in (
        "a = b / c / d",
        "f(a) / 2 / x",
        "items[0] / 2 / x",
        "obj.return / 2 / x",
        "this.#delete / 2 / y",
        "x++ / 2 / y",
        "a = 1. / 2 / x",
        "x = y\n/re/g.test(z)",
        "x = {a: 1} / 2 / y",
        "x = function () {} / 2 / y",
        "x = class {} / 2 / y",
        "x = of / 2 / y",
        # Names can end with a combining mark, and U+FEFF is white space.
        "r = \u0917\u0924\u093f / 2 / x",
        "r = a\ufeff / 2 / x",
    ):
        assert literals(text) == []
    assert literals("`a` / 2 / x") == [("template", "`a`")]
    assert literals("'a' / 2 / x") == [("string", "'a'")]
    # Elsewhere it starts a regular expression, also after the condition of if, for,
    # while or with, after a block and after a keyword such as return or typeof.
    for text in (
        "return /re/",
        "x = typeof /re/",
        "[/re/]",
        "a && /re/",
        "if (ok) /re/.test(s)",
        "for (const k in o) /re/.test(k)",
        "while (i--) /re/.test(s)",
        "function f() {}\n/re/.test(s)",
        "class A extends B {}\n/re/.test(s)",
        "x = 1; class A {}\n/re/.test(s)",
        "try {} finally {}\n/re/.test(s)",
        "x = () => {}\n/re/.test(s)",
        "x = 1; {}\n/re/.test(s)",
        "for (const m of /re/.exec(s)) {}",
        "for await (const m of g) /re/.test(m)",
        "class A extends /re/.constructor {}",
    ):
        assert literals(text) == [("regex", "/re/")]
    assert literals("r = /[/]\"/g; s = '\"';") == [("regex", '/[/]"/g'), ("string", "'\"'")]
    assert literals("r = /\\/'/; s = 'x';") == [("regex", "/\\/'/"), ("string", "'x'")]
    assert literals("a = 1 /* c */ / 2 / b") == [("comment", "/* c */")]
    assert literals("#!/usr/bin/env node\nx = /a/") == [("comment", "#!/usr/bin/env node"), ("regex", "/a/")]
    # Line comments and the hashbang line also end at CR, U+2028 and U+2029.
    for line_end in "\r\u2028\u2029":
        assert literals(f"a = 1 // c{line_end}s = 'x'") == [("comment", "// c"), ("string", "'x'")]
        assert literals(f"#!node{line_end}s = 'x'") == [("comment", "#!node"), ("string", "'x'")]
    # In JSX a "/" after "<" closes a tag, and braces in attributes and children hold
    # expressions, so a "/" after them divides.
    assert literals("<p>a</p>{/* 'x' */}") == [("comment", "/* 'x' */")]
    assert literals('<Foo a={b} {...c} /><a href="/x">') == [("string", '"/x"')]
    # A quote right after a name is an apostrophe, unless the name is a keyword such as
    # return, and a JSX attribute string can span lines.
    assert literals("<p>Don't <a href='/x'>y</a></p>") == [("string", "'/x'")]
    assert literals('return"a"+b') == [("string", '"a"')]
    assert literals('<p title="a\nb" id="c">') == [("string", '"a\nb"'), ("string", '"c"')]
    # A regular expression never spans lines. One that does not close on its line was
    # a division, and every later "/" on that line divides too.
    assert literals("a = (/b\nc / d)") == []
    assert literals("x = (/[ /y/ + 1)") == []
    # Template literals nest through their substitutions, which hold code.
    assert literals("t = `a ${ {b: `c ${d}`}.b } e`") == [
        ("template", "`a ${ {b: `c ${d}`}.b } e`"),
        ("substitution", "${ {b: `c ${d}`}.b }"),
        ("template", "`c ${d}`"),
        ("substitution", "${d}"),
    ]
    # A quoted string ends at its line end unless a backslash continues it. A comment,
    # template or substitution that is never closed runs to the end of the file.
    assert literals("s = 'abc\nx = 'd';") == [("string", "'abc"), ("string", "'d'")]
    assert literals('s = "a\\\nb";') == [("string", '"a\\\nb"')]
    assert literals('s = "a\\\r\nb";') == [("string", '"a\\\r\nb"')]
    assert literals("t = `a\\` b` + c") == [("template", "`a\\` b`")]
    assert literals("a = 1; /* note\nb = 'x';") == [("comment", "/* note\nb = 'x';")]
    assert literals("t = `a ${b + `c\nd") == [
        ("template", "`a ${b + `c\nd"),
        ("substitution", "${b + `c\nd"),
        ("template", "`c\nd"),
    ]


def test_js_sql_templates_are_read_without_their_substitutions():
    # Code in a substitution, such as a replace call, is not SQL text of the template,
    # and a template or string nested in one is reported on its own line.
    assert javascript_patterns(
        'const file = `${name.replace(/-/g, "_")}.json`;\n'
        "const select = `SELECT * FROM items WHERE id = ${id}`;\n"
        "const remove = `${flag\n"
        "  ? `DELETE FROM items WHERE id = ${id}`\n"
        '  : ""}`;\n'
        'const update = `${"UPDATE items SET name = " + name}`;\n'
        'const where = id + " OR DELETE FROM t";\n'
    ) == {(2, "sql-construction"), (4, "sql-construction"), (6, "sql-construction"), (7, "sql-construction")}


def test_js_rules_skip_regular_expression_text():
    # The text of a regular expression is no secret, SQL or call.
    assert (
        javascript_patterns(
            "const check = /password = 'hunter22'/;\n"
            'const pattern = /SELECT "name"/.source + table;\n'
            "const call = /eval\\(x\\)/;\n"
        )
        == set()
    )


def test_js_jsx_markup_keeps_literals_masked(tmp_path):
    # JSX closing tags, comments in braces, apostrophes in text and attribute strings
    # that span lines keep every literal masked.
    (tmp_path / "Account.js").write_text(
        "export function Account({ user, props }) {\n"
        "  return (\n"
        '    <section className="account">\n'
        "      <h1>Account</h1>{/*\n"
        "        eval(debugHook) stays until PIN first-private-segment rotates\n"
        "      */}\n"
        "      <p>Don't share <a href='/keys/second-private-segment'>keys</a> {eval(a)}</p>\n"
        '      <a onClick={() => eval(b)}>Run</a> <a href="https://x.test/?key=third-private-segment">docs</a>\n'
        "      <Code text={`run fourth-private-segment\n"
        "      `} /> {eval(c)}\n"
        '      <Input value={user.name} {...props} /><a href="/fifth-private-segment">x</a> {eval(d)}\n'
        '      <p title="first line\n'
        '        sixth-private-segment">{eval(e)}</p>\n'
        '      <span>{page} / {pages}</span> <a href="/seventh-private-segment">{eval(f)}</a>\n'
        "    </section>\n"
        "  );\n"
        "}\n",
        encoding="utf-8",
    )
    with Repository(tmp_path / "store.db") as repo:
        sid = run_source_scan(tmp_path, repo)
        assert repo.get_scan(sid)["status"] == "completed"
        assert evidence(repo.list_findings(sid)) == {
            ("Account.js", 7): '<p>Don\'t share <a href="[REDACTED]">keys</a> {eval(a)}</p>',
            ("Account.js", 8): '<a onClick={() => eval(b)}>Run</a> <a href="[REDACTED]">docs</a>',
            ("Account.js", 10): "} /> {eval(c)}",
            ("Account.js", 11): '<Input value={user.name} {...props} /><a href="[REDACTED]">x</a> {eval(d)}',
            ("Account.js", 13): ">{eval(e)}</p>",
            ("Account.js", 14): '<span>{page} / {pages}</span> <a href="[REDACTED]">{eval(f)}</a>',
        }
        assert "private-segment" not in json.dumps(export_scan(repo, sid))
    assert b"private-segment" not in (tmp_path / "store.db").read_bytes()


def test_js_unclosed_literals_mask_the_rest_of_their_line_or_file(tmp_path):
    sources = {
        "string.js": "eval(a); const s = 'first-private-segment\neval(b);\n",
        "template.js": "eval(a); const t = `second-private-segment\neval(b);\n",
        "comment.js": "eval(a); /* third-private-segment\neval(b);\n",
        "substitution.js": "eval(a); const u = `${run('fourth-private-segment')\neval(b);\n",
    }
    for name, text in sources.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    with Repository(tmp_path / "store.db") as repo:
        sid = run_source_scan(tmp_path, repo)
        assert repo.get_scan(sid)["status"] == "completed"
        assert evidence(repo.list_findings(sid)) == {
            ("comment.js", 1): 'eval(a); "[REDACTED]"',
            ("string.js", 1): 'eval(a); const s = "[REDACTED]"',
            ("string.js", 2): "eval(b);",
            ("substitution.js", 1): 'eval(a); const u = "[REDACTED]"',
            ("template.js", 1): 'eval(a); const t = "[REDACTED]"',
        }
        assert "private-segment" not in json.dumps(export_scan(repo, sid))
    assert b"private-segment" not in (tmp_path / "store.db").read_bytes()


# Inputs that took quadratic time or longer. The child prints the seconds of each.
LINEAR_SCAN = """
import time
from appsec.sast import javascript_patterns, javascript_spans, safe_source_lines

for text in (
    "x = 1;\\n" + "(/[" * 200_000,  # regular expressions that never close
    "`${" * 200_000,  # substitutions that never close
    '"SELECT a" + ' * 60_000 + "b;",  # SQL strings joined by +
    "eval(x);\\n" * 80_000,  # a finding on every line
    "x = " + "a" * 400_000,  # one long name
    "`" + "$" * 400_000,  # a long template
    "a'" * 200_000,  # apostrophes
    'a="x\\n' * 100_000,  # attribute strings that never close
):
    started = time.perf_counter()
    spans = javascript_spans(text)
    javascript_patterns(text, spans)
    safe_source_lines(text, "javascript", spans)
    print(time.perf_counter() - started)
"""


def test_js_scanning_stays_linear_for_hostile_input():
    # In a child process a scan far from linear fails at the timeout, where it would
    # otherwise run for hours.
    result = subprocess.run(
        [sys.executable, "-c", LINEAR_SCAN],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
        cwd=Path(__file__).resolve().parents[1],
    )
    seconds = [float(line) for line in result.stdout.split()]
    assert len(seconds) == 8 and max(seconds) < 5


def test_sources_with_a_utf8_byte_order_mark_are_scanned(tmp_path, capsys):
    bom = b"\xef\xbb\xbf"
    (tmp_path / "marked.py").write_bytes(bom + b'eval(user)\npassword = "tenth-private-segment"\n')
    (tmp_path / "marked.js").write_bytes(bom + b"eval(input);\n")
    (tmp_path / "marked.c").write_bytes(bom + b"int run(void) { return system(cmd); }\n")
    # A directive on the first line is still a directive: a macro body and a string macro.
    (tmp_path / "macro.c").write_bytes(bom + b"#define RUN(x) system(x)\n")
    (tmp_path / "format.c").write_bytes(
        bom + b'#define FMT "%d\\n"\nint show(int n) { return printf(FMT, n); }\n'
    )
    with Repository(":memory:") as repo:
        sid = run_source_scan(tmp_path, repo, languages=["python", "javascript", "c"])
        assert repo.get_scan(sid)["status"] == "completed"
        assert evidence(repo.list_findings(sid)) == {
            ("marked.py", 1): "eval(user)",
            ("marked.py", 2): 'password = "[REDACTED]"',
            ("marked.js", 1): "eval(input);",
            ("marked.c", 1): "int run(void) { return system(cmd); }",
        }
    database = str(tmp_path / "cli.db")
    assert main(["--db", database, "source-scan", str(tmp_path / "marked.py")]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == 2


def test_unexpected_error_stops_the_source_scan_without_completing_it(tmp_path, monkeypatch, capsys):
    for name, text in (("a.py", "eval(user)\n"), ("b.py", "eval(user)  # stop\n"), ("c.py", "eval(user)\n")):
        (tmp_path / name).write_text(text, encoding="utf-8")

    def patterns(text):
        if "stop" in text:
            raise RuntimeError("eleventh-private-segment")
        return python_patterns(text)

    monkeypatch.setattr("appsec.sast.python_patterns", patterns)
    with Repository(":memory:") as repo:
        sid = run_source_scan(tmp_path, repo)
        scan = repo.get_scan(sid)
        assert scan["status"] == "partial"
        assert scan["errors"] == [
            "Source scan stopped by an unexpected RuntimeError; source detail withheld."
        ]
        assert [r["location"]["file_path"] for r in repo.list_findings(sid)] == ["a.py"]
        assert "private-segment" not in json.dumps(export_scan(repo, sid))
    assert main(["--db", str(tmp_path / "cli.db"), "source-scan", str(tmp_path)]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "partial"


def test_source_cli_export_and_dashboard(tmp_path):
    from appsec.dashboard import create_app

    database, output = tmp_path / "source.db", tmp_path / "source.json"
    assert main(["--db", str(database), "source-scan", "tests/fixtures/source", "--output", str(output)]) == 0
    payload = json.loads(output.read_text())
    client = create_app(database).test_client()
    result = client.get(f"/scans/{payload['scan']['id']}/export.json").get_json()
    assert result["findings"] == payload["findings"]
    page = client.get(f"/findings/{payload['findings'][0]['id']}")
    assert page.status_code == 200
    assert b"Manual review" in page.data or b"manual review" in page.data


def test_source_file_names_that_are_not_utf8_are_stored_escaped(tmp_path):
    from appsec.dashboard import create_app

    database, output, source = tmp_path / "source.db", tmp_path / "source.json", tmp_path / "src"
    source.mkdir()
    try:
        with open(os.fsencode(source) + b"/bad-\xff.py", "wb") as stream:
            stream.write(b"eval(input())\n")
    except OSError:
        pytest.skip("this file system only accepts UTF-8 names")
    (source / "good.py").write_text("eval(input())\n", encoding="utf-8")
    assert main(["--db", str(database), "source-scan", str(source), "--output", str(output)]) == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert [f["location"]["file_path"] for f in payload["findings"]] == ["bad-\\xff.py", "good.py"]
    assert payload["scan"]["errors"] == []
    page = create_app(database).test_client().get(f"/scans/{payload['scan']['id']}")
    assert page.status_code == 200 and "bad-\\xff.py" in page.get_data(as_text=True)


NATIVE = "tests/fixtures/native"
NATIVE_FINDINGS = [
    ("insecure.c", 11, "command-execution"),
    ("insecure.c", 16, "format-string"),
    ("insecure.c", 17, "format-string"),
    ("insecure.c", 22, "command-execution"),
    ("insecure.c", 28, "unbounded-copy"),
    ("insecure.c", 29, "unbounded-copy"),
    ("insecure.c", 30, "unbounded-write"),
    ("insecure.c", 35, "unbounded-write"),
    ("insecure.c", 41, "unbounded-read"),
    ("insecure.c", 42, "unbounded-read"),
    ("insecure.cpp", 10, "format-string"),
    ("insecure.cpp", 11, "command-execution"),
    ("insecure.cpp", 17, "unbounded-copy"),
    ("insecure.cpp", 18, "unbounded-write"),
    ("insecure.cpp", 19, "unbounded-read"),
]
NATIVE_C_FINDINGS = [finding for finding in NATIVE_FINDINGS if finding[0] == "insecure.c"]


def locations(results):
    return sorted(
        (r["location"]["file_path"], r["location"]["line"], r["location"]["pattern_id"]) for r in results
    )


def evidence(results):
    return {(r["location"]["file_path"], r["location"]["line"]): r["evidence"]["source"] for r in results}


def test_c_cpp_rules_report_exact_suspected_injection_findings(tmp_path):
    with Repository(tmp_path / "native.db") as repo:
        sid = run_source_scan(NATIVE, repo, languages=["c", "cpp"])
        assert repo.get_scan(sid)["status"] == "completed"
        results = repo.list_findings(sid)
        assert locations(results) == NATIVE_FINDINGS
        assert {r["check_id"] for r in results} == {
            "sast.command-execution",
            "sast.format-string",
            "sast.unbounded-copy",
            "sast.unbounded-write",
            "sast.unbounded-read",
        }
        assert all(r["confidence"] == "suspected" and r["severity"] == "high" for r in results)
        assert all(
            r["owasp"] == {"edition": "2021", "category": "A03:2021", "name": "Injection"} for r in results
        )
        languages = {r["location"]["file_path"]: r["evidence"]["verification"]["language"] for r in results}
        assert languages == {"insecure.c": "c", "insecure.cpp": "cpp"}
        assert all(r["evidence"]["verification"]["executed"] is False for r in results)
        sources = evidence(results)
        assert sources[("insecure.c", 22)] == 'return popen(directory, "[REDACTED]");'
        assert sources[("insecure.c", 30)] == 'sprintf(greeting, "[REDACTED]", user_name);'
        assert sources[("insecure.cpp", 11)] == 'std::system(("[REDACTED]" + entry).c_str());'
        assert sources[("insecure.cpp", 19)] == 'std::sscanf(entry.c_str(), "[REDACTED]", name);'
        titles = {r["location"]["pattern_id"]: r["title"] for r in results}
        assert titles["unbounded-copy"] == "String copy without a size limit"
        assert titles["unbounded-write"] == "Formatted write without a size limit"
        assert titles["unbounded-read"] == "Input read without a size limit"
        assert "fixture-archive" not in json.dumps(export_scan(repo, sid))
    assert b"fixture-archive" not in (tmp_path / "native.db").read_bytes()


def test_directory_scans_read_c_cpp_only_when_selected(tmp_path):
    mixed = tmp_path / "mixed"
    shutil.copytree("tests/fixtures/source", mixed)
    shutil.copytree(NATIVE, mixed / "native")
    with Repository(":memory:") as repo:
        sid = run_source_scan(NATIVE, repo)
        assert repo.get_scan(sid)["status"] == "partial" and repo.list_findings(sid) == []
        assert repo.get_scan(sid)["limitations"] == ["No supported source files were analyzed."]
        default = repo.list_findings(run_source_scan(mixed, repo))
        assert len(default) == 6
        assert {r["evidence"]["verification"]["language"] for r in default} == {"python", "javascript"}
        everything = repo.list_findings(run_source_scan(mixed, repo, languages=SOURCE_LANGUAGES))
        assert len(everything) == 6 + len(NATIVE_FINDINGS)
        only_c = repo.list_findings(run_source_scan(mixed, repo, languages="c"))
        assert locations(only_c) == [("native/" + name, line, rule) for name, line, rule in NATIVE_C_FINDINGS]
        for wrong in (["rust"], []):
            with pytest.raises(ValueError, match="languages"):
                run_source_scan(NATIVE, repo, languages=wrong)
        with pytest.raises(ValueError, match="not selected"):
            run_source_scan(f"{NATIVE}/insecure.c", repo, languages=["python"])
        # As in GCC, an upper-case .C file is C++.
        upper = tmp_path / "upper"
        upper.mkdir()
        (upper / "tool.C").write_text("int run(const char *c) { return system(c); }\n", encoding="utf-8")
        found = repo.list_findings(run_source_scan(upper, repo, languages=["cpp"]))
        assert [r["evidence"]["verification"]["language"] for r in found] == ["cpp"]
        assert repo.list_findings(run_source_scan(upper, repo, languages=["c"])) == []


def test_c_cpp_skip_literals_declarations_members_comments_raw_strings_and_macros():
    for name in ("safe.c", "safe.cpp"):
        source = (Path(NATIVE) / name).read_text(encoding="utf-8")
        assert c_patterns(source) == set(), name
    assert c_patterns("int system(const char *c);\nFILE *popen(const char *c, const char *m);") == set()
    assert c_patterns("obj.system(cmd); ptr->printf(msg); ns::system(cmd); my_system(cmd);") == set()
    assert c_patterns("Runner<int>::system(cmd);\nboost::process::system(cmd);") == set()
    assert c_patterns("#define RUN(c) system(c)\nint main(void) { return 0; }") == set()
    glibc = "__fortify_function int\n__NTH (sprintf (char *__restrict __s, const char *__restrict __fmt, ...))\n{}"
    assert c_patterns(glibc) == set()
    assert c_patterns("int Foo::printf(const char *f);\nstd::system(std::string command);") == set()


def test_c_cpp_macro_bodies_end_where_the_directive_ends():
    # A continued string or a multiline comment keeps the directive going.
    assert c_patterns('#define RUN(c) do { const char *s = "x\\\n"; system(c); } while (0)\nint z;') == set()
    assert c_patterns("#define RUN(c) /* run it\n   in a shell */ system(c)\nsystem(cmd);") == {
        (3, "command-execution")
    }
    assert c_patterns("/* banner\n */ #define RUN(c) system(c)\nsystem(cmd);") == {(3, "command-execution")}
    assert c_patterns('const char *s = "abc\\\n#define X";\nsystem(cmd);') == {(3, "command-execution")}


def test_c_cpp_flag_qualified_wrapped_and_later_format_arguments():
    assert c_patterns("::system(cmd);\nstd::system(cmd.c_str());\n::std::system(cmd);") == {
        (1, "command-execution"),
        (2, "command-execution"),
        (3, "command-execution"),
    }
    assert c_patterns('x = *popen(cmd, "r");\nreturn system(\n  cmd);\n(void) system(cmd);') == {
        (1, "command-execution"),
        (2, "command-execution"),
        (4, "command-execution"),
    }
    assert c_patterns('int f(const char *c) { return ::system(c); }\nelse ::popen(c, "r");') == {
        (1, "command-execution"),
        (2, "command-execution"),
    }
    casts = (
        "std::system(reinterpret_cast<const char *>(buf));\nprintf(user, static_cast<unsigned int>(n));\n"
        "std::printf(fmt, std::numeric_limits<long long>::max());"
    )
    assert c_patterns(casts) == {(1, "command-execution"), (2, "format-string"), (3, "format-string")}
    assert c_patterns("ok && system(cmd);\nok || system(cmd);\nif (not system(cmd)) {}") == {
        (1, "command-execution"),
        (2, "command-execution"),
        (3, "command-execution"),
    }
    assert c_patterns('snprintf(buf, sizeof buf, fmt, x);\nsnprintf(buf, sizeof buf, "%d", x);') == {
        (1, "format-string")
    }
    assert c_patterns('syslog(LOG_ERR, msg);\nsyslog(LOG_ERR, "%s", msg);\nwprintf(L"%ls", w);') == {
        (1, "format-string")
    }
    assert c_patterns('printf((const char *)buf);\nprintf(tr("Hi %s"), n);\nprintf(PRIu64, n);') == {
        (1, "format-string"),
        (2, "format-string"),
        (3, "format-string"),
    }
    assert c_patterns('system(("ls"));\nprintf(gettext("%s"), n);\nprintf(u8"%s" "\\n", n);') == set()


def test_c_cpp_wrappers_string_macros_null_commands_and_overloads():
    assert c_patterns("if (system(NULL)) {}\nsystem(nullptr);\nsystem(0);\nsystem((char *)NULL);") == set()
    assert c_patterns("system(((void *)0));\nsystem((char *)cmd);") == {(2, "command-execution")}
    assert c_patterns(
        'fprintf(stderr, __FILE__);\n#define FMT "%" PRIu64 "\\n"\nprintf(FMT, n);\nprintf(__func__);'
    ) == {(4, "format-string")}
    assert c_patterns(
        '_wsystem(_T("dir"));\n_tsystem(TEXT("dir"));\nsystem((char *)"ls");\n_wsystem(_T(cmd));'
    ) == {(4, "command-execution")}
    assert (
        c_patterns(
            'printf(PROG ": %s\\n", name);\nprintf("%" PRIu64 "\\n", n);\nprintf(__FILE__ ":%d\\n", __LINE__);'
        )
        == set()
    )
    assert c_patterns(
        'printf(ngettext("%d file", "%d files", n), n);\nprintf(dgettext("app", "%s"), x);\n'
        'printf(ngettext(one, "%d files", n), n);'
    ) == {(3, "format-string")}
    macros = (
        '#define USAGE "usage: %s\\n"\n#if A\n#define CMD "ls"\n#else\n#define CMD \\\n  "dir"\n#endif\n'
        '#define MIXED "x"\n#ifdef B\n#define MIXED name\n#endif\n#define CALL(x) "y"\n'
        "printf(USAGE, argv[0]);\nsystem(CMD);\nprintf(MIXED);\nprintf(CALL);\nprintf(OTHER);"
    )
    assert c_patterns(macros) == {(15, "format-string"), (16, "format-string"), (17, "format-string")}
    # v variants forward a format that a wrapper received. Wrappers are not followed.
    assert c_patterns("vfprintf(stderr, fmt, ap);\nvprintf(fmt, ap);\nvsnprintf(buf, n, fmt, ap);") == set()
    # A literal before the format position means another overload or a project macro.
    assert c_patterns('swprintf(buf, L"%ls", w);\ndprintf("x %d", n);\nswprintf(buf, count, fmt, w);') == {
        (3, "format-string")
    }


def rules_by_line(source):
    found = {}
    for line, rule in c_patterns(source):
        found.setdefault(line, set()).add(rule)
    return found


def test_c_cpp_unbounded_copy_reports_strings_without_a_fixed_length():
    source = (
        "strcpy(name, user);\n"
        'strcat(path, "/");\n'
        "std::strcpy(buffer, text.c_str());\n"
        'wcscpy(wide, L"fixed");\n'
        'end = stpcpy(stpcpy(buffer, directory), "/");\n'
        'strcpy(buffer, PROG ": ");\n'
        # A translation can be longer than its original. N_ only marks a literal for
        # translation and TEXT and _T only make it wide, so they keep its length.
        'strcpy(buffer, _("Saved"));\n'
        '_tcscpy(buffer, _T("fixed"));\n'
        "lstrcatW(buffer, name);\n"
        'strcpy(buffer, done ? "yes" : "no");\n'
        'strcpy(buffer, N_("Saved"));\n'
    )
    assert c_patterns(source) == {
        (1, "unbounded-copy"),
        (3, "unbounded-copy"),
        (5, "unbounded-copy"),
        (7, "unbounded-copy"),
        (9, "unbounded-copy"),
        (10, "unbounded-copy"),
    }
    macros = (
        '#define GREETING "hello"\n#define SAVED _("Saved")\n#define WIDE _T("w")\n#define MARKED N_("m")\n'
        "strcpy(buffer, GREETING);\nstrcpy(buffer, SAVED);\n_tcscpy(buffer, WIDE);\nstrcpy(buffer, __FILE__);\n"
        "strcpy(buffer, MARKED);"
    )
    assert c_patterns(macros) == {(6, "unbounded-copy")}
    assert (
        c_patterns(
            "char *strcpy(char *dest, const char *src);\nobj.strcpy(a, b); ptr->strcat(a, b);\n"
            'str::strcpy(a, b);\nstrcpy(a, b, sizeof a);\nstrcpy("x", name);\n#define COPY(a, b) strcpy(a, b)'
        )
        == set()
    )


def test_c_cpp_unbounded_write_reports_formats_that_can_print_any_length():
    reported = (
        'sprintf(buf, "%s", name);',
        'sprintf(buf, "%-20s|", name);',
        'sprintf(buf, "%.*s", n, name);',
        'sprintf(buf, "%*d", width, n);',
        'sprintf(buf, "%.2f", ratio);',
        'sprintf(buf, "%ls", wide);',
        'sprintf(buf, "%1$s", name);',
        'sprintf(buf, "%m");',
        'sprintf(buf, "%\\x73", name);',
        'sprintf(buf, "%" "s", name);',
        'sprintf(buf, "%" OFF_FMT "u", n);',
        'sprintf(buf, done ? "%d" : "%u", n);',
        'sprintf(buf, "100%");',
        "vsprintf(buf, format, args);",
        'std::sprintf(buf, ngettext("%d file", "%s files", n), n);',
        'wsprintfW(buf, L"%s", name);',
        '_stprintf(buf, _T("%s"), name);',
        # A translation can be longer than its original, as for copies, also inside
        # parentheses or another wrapper.
        'sprintf(buf, _("%d files"), n);',
        'sprintf(buf, ngettext("%d file", "%d files", n), n);',
        'sprintf(buf, (_("%d files")), n);',
        'sprintf(buf, _T(_("%d")), n);',
        # MSVC prints a counted string of any length for %Z, and a digit from another
        # script is not a precision.
        'sprintf(buf, "%Z%d", &text, n);',
        'sprintf(buf, "%.\u0663s", name);',
        # GCC keeps the low bits of an escape that is too large for the literal.
        'std::sprintf(buf, "\\x{125}s", name);',
        'sprintf(buf, "\\o{445}s", name);',
        'sprintf(buf, "\\x00000125s", name);',
        'sprintf(buf, u"\\x{10025}s", name);',
        'sprintf(buf, "\\x000000025s", name);',
        'sprintf(buf, "\\x{25}s", name);',
        'sprintf(buf, "\\o{45}s", name);',
        'sprintf(buf, "\\u{25}s", name);',
        'sprintf(buf, "\\N{PERCENT SIGN}s", name);',
    )
    bounded = (
        'sprintf(buf, "%d-%u %c %p %x %%", a, b, c, d, e);',
        'sprintf(buf, "%.32s", name);',
        'sprintf(buf, "%.s", name);',
        'sprintf(buf, "%2$.8s %1$05d", n, name);',
        'sprintf(buf, "%" PRIu64 "\\n", n);',
        'sprintf(buf, "%08" PRIx32, n);',
        'sprintf(buf, "%e %g %a %I64d %lld %zu", x, y, z, a, b, c);',
        'sprintf(buf, "%08I64X %5Iu %w32d %wf32d %He %De %DDe", a, b, c, d, e, f, g);',
        'sprintf(buf, N_("%d files"), n);',
        '_stprintf(buf, _T("%d"), n);',
        'sprintf(buf, U"\\x{10025}s", name);',
        # The function reads the joined format up to its first null character.
        'sprintf(buf, "%d\\0%s", n, name);',
        'sprintf(buf, _T("%d\\0") _T("%s"), n, name);',
        'sprintf(buf, (const char *)"%d", n);',
        'sprintf(buf, ("%d"), n);',
        'sprintf(buf, R"(%d)", n);',
        'sprintf(buf, "%\\\n.8s", name);',
        'sprintf(buf, R"x(%d\n%u)x", a, b);',
        'sprintf(buf, "%%s");',
        'sprintf(buf, "%\\045s");',
        'sprintf("%s", name);',
        "sprintf(buf, NULL);",
        'snprintf(buf, sizeof buf, "%s", name);',
        "int sprintf(char *s, const char *format, ...);",
        'out.sprintf(buf, "%s", name);',
    )
    for source in reported:
        assert "unbounded-write" in rules_by_line(source).get(1, set()), source
    for source in bounded:
        assert c_patterns(source) == set(), source
    # A format that is not a literal is also a format-string finding, except in vsprintf,
    # which forwards the format of its caller.
    assert c_patterns("sprintf(buf, fmt, x);\nvsprintf(buf, fmt, ap);") == {
        (1, "format-string"),
        (1, "unbounded-write"),
        (2, "unbounded-write"),
    }


def test_c_cpp_unbounded_read_reports_gets_and_string_conversions_without_a_width():
    reported = (
        "gets(line);",
        "if (std::gets(line)) {}",
        "_getws(wide);",
        'scanf("%s", name);',
        'scanf("%0s", name);',
        'scanf("%[^\\n]", line);',
        'scanf("%[]x]", set);',
        'scanf("%ls", wide);',
        'sscanf(line, "%d %s", &n, word);',
        'fscanf(input, "%*d %S", wide);',
        'swscanf(text, L"%ls", out);',
        '_tscanf(_T("%s"), name);',
        'sscanf(line, "%2$s %1$d", &n, word);',
        'scanf("%\'s", name);',
        'scanf("%I\'s", name);',
        'sscanf(line, "\\x{25}s", word);',
        'sscanf(line, "%\\N{LATIN SMALL LETTER S}", word);',
        'scanf("%ws %hs", wide, name);',
        # Translators keep the conversions of a format, so the original is read, also
        # inside parentheses.
        'sscanf(line, _("%d %s"), &n, word);',
        'sscanf(line, (_("%s")), word);',
        'sscanf(line, N_("%s"), word);',
    )
    bounded = (
        "fgets(line, sizeof line, stdin);",
        "gets_s(line, sizeof line);",
        'scanf("%63s", name);',
        'scanf("%*s %d", &n);',
        'scanf("%ms", &copy);',
        'scanf("%m[a-z]", &copy);',
        'scanf("%20[^\\n]", line);',
        'scanf("%c %5c %as", &c, five, &x);',
        'fscanf(input, "%" SCNu64, &n);',
        'scanf("%" STR(LEN) "s", name);',
        "scanf(format, name);",
        'sscanf("1 abc", "%d %s", &n, word);',
        "reader.gets(line);",
        "gets();\ngets(line, size);",
        "char *gets(char *s);\nint sscanf(const char *s, const char *format, ...);",
        'vsscanf(line, "%s", args);',
        'scanf(done ? "%s" : "%d", buf);',
        'sscanf(line, "%d\\0%s", &n, word);',
        'sscanf(line, N_("%d\\0") "%s", &n, word);',
        'sscanf(line, N_("%15s"), word);',
        'scanf("%\'*s %d", &n);',
    )
    for source in reported:
        assert c_patterns(source) == {(1, "unbounded-read")}, source
    for source in bounded:
        assert c_patterns(source) == set(), source


def test_c_cpp_buffer_size_rules_cover_every_listed_function():
    copies = (
        *("strcpy", "strcat", "stpcpy", "wcscpy", "wcscat", "wcpcpy", "_tcscpy", "_tcscat"),
        *("_mbscpy", "_mbscat", "lstrcpy", "lstrcpyA", "lstrcpyW", "lstrcat", "lstrcatA", "lstrcatW"),
    )
    writes = (
        *("sprintf", "vsprintf", "_stprintf", "_vstprintf", "wsprintf", "wsprintfA", "wsprintfW"),
        *("wvsprintf", "wvsprintfA", "wvsprintfW"),
    )
    for name in copies:
        assert c_patterns(f'{name}(buffer, name);\n{name}(buffer, "fixed");') == {(1, "unbounded-copy")}, name
    for name in writes:
        assert c_patterns(f'{name}(buffer, "%s", name);\n{name}(buffer, "%d", n);') == {
            (1, "unbounded-write")
        }, name
    for name in ("gets", "_getws", "_getts"):
        assert c_patterns(f"{name}(line);") == {(1, "unbounded-read")}, name
    for name in ("scanf", "wscanf", "_tscanf"):
        assert c_patterns(f'{name}("%s", word);\n{name}("%15s", word);') == {(1, "unbounded-read")}, name
    for name in ("fscanf", "fwscanf", "_ftscanf", "sscanf", "swscanf", "_stscanf"):
        assert c_patterns(f'{name}(input, "%s", word);\n{name}(input, "%15s", word);') == {
            (1, "unbounded-read")
        }, name


def test_c_cpp_format_reading_is_bounded_for_hostile_input():
    started = time.perf_counter()
    assert c_patterns("sprintf(buf, " + '"%d" ' * 50_000 + ");") == set()
    assert c_patterns('sprintf(buf, "' + "%" * 200_001 + '");') == {(1, "unbounded-write")}
    assert c_patterns('scanf("%' + "9" * 100_000 + 's", name);') == set()
    assert c_patterns('sprintf(buf, "\\x' + "f" * 100_000 + '");') == set()
    # A line of unclosed \N{ escapes is read once, not once for each escape.
    escapes = time.perf_counter()
    assert c_patterns('sprintf(buf, "' + "\\N{" * 20_000 + '");') == set()
    assert time.perf_counter() - escapes < 2
    assert c_patterns('sprintf(buf, "' + "\\x{0" * 20_000 + "\\o{0" * 20_000 + '");') == set()
    assert c_patterns('sprintf(buf, "%d\\N{\ud800}", n);') == set()
    assert c_patterns('scanf("' + "%[" * 100_000 + '", set);') == {(1, "unbounded-read")}
    # Deep nesting and too many translation choices make the text unknown. Deep nesting
    # also stops the literal check of the format-string rule.
    assert c_patterns("sprintf(buf, " + "(" * 20 + '"%d"' + ")" * 20 + ");") == {
        (1, "format-string"),
        (1, "unbounded-write"),
    }
    # Each choice doubles the texts: 8 are read, and 16 are more than the reader keeps.
    choices = 'ngettext("%d", "%s", n) '
    assert c_patterns(f"sscanf(line, {choices * 3}, word);") == {(1, "unbounded-read")}
    assert c_patterns(f"sscanf(line, {choices * 4}, word);") == set()
    assert c_patterns(f"sscanf(line, {choices * 20_000}, word);") == set()
    assert time.perf_counter() - started < 10


def test_c_cpp_unterminated_and_continued_literals_still_mask_text(tmp_path):
    assert c_patterns('system(cmd);\nauto s = R"x(never closed\nsystem(cmd);') == {(1, "command-execution")}
    assert c_patterns("system(cmd); /* never closed\nsystem(cmd);") == {(1, "command-execution")}
    assert c_patterns('const char *s = "never closed\nsystem(cmd);') == {(2, "command-execution")}
    assert c_patterns("// note \\\nsystem(cmd);\nsystem(cmd);") == {(3, "command-execution")}
    for newline in ("\n", "\r\n"):
        source = f'const char *s = "a\\{newline}system(cmd)";{newline}system(cmd);'
        assert c_patterns(source) == {(3, "command-execution")}, repr(newline)
    assert c_patterns("auto n = 1'000; printf(msg);") == {(1, "format-string")}
    assert c_patterns("switch (c) { case'\"': system(cmd); case')': system(cmd); }") == {
        (1, "command-execution")
    }
    (tmp_path / "crlf.c").write_bytes(
        b'system(cmd); const char *s = "abc\\\r\nsecret-crlf-value"; system(cmd2);\r\n'
    )
    (tmp_path / "feed.c").write_bytes(b"\x0c\nint ready;\nsystem(cmd);\n")
    with Repository(":memory:") as repo:
        sid = run_source_scan(tmp_path, repo, languages=["c"])
        assert evidence(repo.list_findings(sid)) == {
            ("crlf.c", 1): 'system(cmd); const char *s = "[REDACTED]"',
            ("crlf.c", 2): "; system(cmd2);",
            ("feed.c", 3): "system(cmd);",
        }
        assert "secret-crlf" not in json.dumps(export_scan(repo, sid))


def test_c_cpp_malformed_and_hostile_input_is_bounded_and_not_fatal(tmp_path):
    assert c_patterns("printf(") == set()
    assert c_patterns("printf();") == set()
    assert c_patterns("/* unterminated comment printf(msg);") == set()
    started = time.perf_counter()
    for hostile in (
        'R"(' * 20_000,
        "/* " * 20_000,
        '"' + '\\"' * 20_000,
        "'" + "\\'" * 20_000,
        "'" * 200_000,
    ):
        assert c_patterns(hostile) == set()
    assert c_patterns("printf(" * 20_000) == set()
    table = "const char *t[] = {" + "\"x\", 'y', " * 80_000 + "};\nsystem(cmd);\n"
    (tmp_path / "table.c").write_text(table, encoding="utf-8")
    (tmp_path / "broken.cpp").write_text(
        'const char *s = "unterminated;\nprintf(msg;\nsystem(cmd);\n', encoding="utf-8"
    )
    (tmp_path / "notes.rb").write_text("system(cmd)", encoding="utf-8")
    with Repository(":memory:") as repo:
        sid = run_source_scan(tmp_path, repo, languages=["c", "cpp"])
        assert repo.get_scan(sid)["status"] == "completed"
        assert locations(repo.list_findings(sid)) == [
            ("broken.cpp", 3, "command-execution"),
            ("table.c", 2, "command-execution"),
        ]
        with pytest.raises(ValueError, match="Python, JavaScript, C or C\\+\\+"):
            run_source_scan(tmp_path / "notes.rb", repo)
    assert time.perf_counter() - started < 10


def test_c_cpp_nested_calls_near_the_size_cap_stay_linear():
    started = time.perf_counter()
    assert c_patterns("popen(" * 142_000 + ")" * 142_000) == {(1, "command-execution")}
    assert time.perf_counter() - started < 10


def test_c_source_cli_language_flag_single_file_and_exit_codes(tmp_path, capsys):
    database, output = tmp_path / "c.db", tmp_path / "c.json"
    assert main(["--db", str(database), "source-scan", f"{NATIVE}/insecure.c", "--output", str(output)]) == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["scan"]["scan_type"] == "SAST" and payload["scan"]["status"] == "completed"
    assert locations(payload["findings"]) == NATIVE_C_FINDINGS
    capsys.readouterr()
    assert main(["--db", str(database), "source-scan", NATIVE]) == 2
    assert json.loads(capsys.readouterr().out)["findings"] == 0
    native = ["--db", str(database), "source-scan", NATIVE, "--language", "c", "--language", "cpp"]
    assert main([*native, "--output", str(output)]) == 0
    assert locations(json.loads(output.read_text(encoding="utf-8"))["findings"]) == NATIVE_FINDINGS
    assert main(["--db", str(database), "source-scan", f"{NATIVE}/insecure.c", "--language", "python"]) == 1
    with pytest.raises(SystemExit) as error:
        main(["--db", str(database), "source-scan", NATIVE, "--language", "rust"])
    assert error.value.code == 2
