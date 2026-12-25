"""Live CPython 3.14 Isolated CVE/Mutant Witness Suite (`H01-H08`, `M01-M02`).

Every test passes (`rc = 0`) on patched read-only `third_party/django` (`6.1.4`),
and fails (`rc = 1`) emitting the exact canonical `WITNESS_*` token when its corresponding
reverse/mutant patch `patches/*.diff` is applied inside an isolated `TemporaryDirectory()`.
"""

from __future__ import annotations

import importlib
import io
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_env() -> Any:
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    mod = importlib.import_module("harness.django_env")
    return mod.load_django_env()


def _patch(obj: Any, attr: str, value: Any) -> None:
    setattr(obj, attr, value)


def test_h01_orm_range_in_sqli() -> None:
    """H01 (CVE-2026-132092): Multi-clause verification of BOTH `zip(strict=True)` AND `Range` 2-RHS."""
    env = _load_env()
    from django.db.models import Transform
    from django.db.models.lookups import In, Range

    score_field = env.ScoreItem._meta.get_field("score")
    col = score_field.get_col("djcert_score_item")
    compiler = env.ScoreItem.objects.all().query.get_compiler("default")
    violations: list[str] = []

    # Clause 1: `FieldGetDbPrepValueIterableMixin.batch_process_rhs` must enforce zip(..., strict=True)
    class MismatchTransform(Transform):
        bilateral = True
        lookup_name = "djcert_h01_mismatch"

        def as_sql(
            self,
            compiler: Any,
            connection: Any,
            function: Any = None,
            template: Any = None,
            arg_joiner: Any = None,
            **extra_context: Any,
        ) -> tuple[str, list[int]]:
            _ = (compiler, connection, function, template, arg_joiner, extra_context)
            return "(%s + %s)", [1, 2]

    in_lookup = In(col, [10, 20])
    _patch(in_lookup, "bilateral_transforms", [MismatchTransform])
    try:
        in_lookup.as_sql(compiler, env.connection)
        violations.append("clause1_batch_process_rhs_missing_zip_strict")
    except ValueError:
        pass

    # Clause 2: `Range.get_rhs_op` must enforce exact 2-element unpacking (`start, end = rhs`)
    range_lookup = Range(col, [10, 20, 30])
    try:
        range_lookup.as_sql(compiler, env.connection)
        violations.append("clause2_range_accepted_3_rhs_elements")
    except ValueError:
        pass

    assert not violations, (
        f"WITNESS_H01_ORM_RANGE_IN_SQLI ({len(violations)}/2 clauses violated): {violations}"
    )


def test_h02_filtered_relation_alias_sqli() -> None:
    """H02 (CVE-2026-1312 + CVE-2026-1287): Multi-clause dotted FilteredRelation + control-char alias."""
    env = _load_env()
    from django.db.models import FilteredRelation, Value

    violations: list[str] = []

    # Clause 1 (CVE-2026-1312): FilteredRelation must reject '.' in alias
    try:
        qs1 = env.Author.objects.annotate(**{"rel.a": FilteredRelation("items")})
        qs1.query.get_compiler("default").as_sql()
        violations.append("clause1_dotted_filtered_relation_alias_accepted")
    except ValueError:
        pass

    # Clause 2 (CVE-2026-1287): check_alias must reject control chars (\x00-\x1F, \x7F-\x9F)
    try:
        qs2 = env.ScoreItem.objects.annotate(**{"bad\x01a": Value(1)}).order_by("bad\x01a")
        qs2.query.get_compiler("default").as_sql()
        violations.append("clause2_control_char_column_alias_accepted")
    except ValueError:
        pass

    assert not violations, (
        f"WITNESS_H02_FILTERED_RELATION_ALIAS_SQLI ({len(violations)}/2 clauses violated): {violations}"
    )


def test_h03_dot_segment_cache_poisoning() -> None:
    """H03 (CVE-2026-125673): build_absolute_uri() must preserve raw dot-segment cache key separation."""
    _load_env()
    from django.http import HttpRequest
    from django.utils.cache import _generate_cache_header_key

    req_dot = HttpRequest()
    req_dot.META = {"SERVER_NAME": "example.com", "SERVER_PORT": "80", "HTTP_HOST": "example.com"}
    req_dot.path = "/a/../b"
    req_dot.path_info = "/a/../b"

    req_clean = HttpRequest()
    req_clean.META = {"SERVER_NAME": "example.com", "SERVER_PORT": "80", "HTTP_HOST": "example.com"}
    req_clean.path = "/b"
    req_clean.path_info = "/b"

    uri_dot = req_dot.build_absolute_uri()
    uri_clean = req_clean.build_absolute_uri()
    key_dot = _generate_cache_header_key("", req_dot)
    key_clean = _generate_cache_header_key("", req_clean)

    assert uri_dot != uri_clean and key_dot != key_clean, (
        f"WITNESS_H03_DOT_SEGMENT_CACHE_POISONING: dot-segment URI collapsed to {uri_dot!r} "
        f"(cache key collision {key_dot!r} == {key_clean!r})"
    )


def test_h04_modelformset_editable_pk_idor() -> None:
    """H04 (CVE-2026-87975): BaseModelFormSet.save_existing_objects() must block forged editable PKs."""
    env = _load_env()
    from scripts.run_m2_py_o_child import eval_formset_case

    forged_mutated = eval_formset_case(env, submitted_pk=999, qs_min=10, qs_max=20)
    assert not forged_mutated, (
        "WITNESS_H04_MODELFORMSET_EDITABLE_PK_IDOR: forged editable PK=999 outside queryset [10..20] "
        "was deleted via BaseModelFormSet.save_existing_objects()"
    )


def test_h05_truncator_html_boundary_xss() -> None:
    """H05 (CVE-2026-115868): Truncator.chars(html=True) must escape exact-length boundary text."""
    _load_env()
    from django.utils.text import Truncator

    payload = '"a"b"c"d"e"f'
    rendered = Truncator(payload).chars(len(payload), html=True)
    assert '"' not in rendered and "&quot;" in rendered, (
        f"WITNESS_H05_TRUNCATOR_HTML_BOUNDARY_XSS: exact-fit HTML text returned unescaped: {rendered!r}"
    )


def test_h06_header_param_quadratic_dos() -> None:
    """H06 (CVE-2026-84429): parse_header_parameters() must scan quoted separators in linear steps."""
    _load_env()
    from django.utils import http as django_http

    n_sep = 200
    payload = 'text/plain; a="' + (";" * n_sep)
    http_file = str(Path(django_http.__file__).resolve())
    steps = 0

    def _tracer(frame: Any, event: str, _arg: Any) -> Any:
        nonlocal steps
        if event == "line" and str(Path(frame.f_code.co_filename).resolve()) == http_file:
            steps += 1
        return _tracer

    sys.settrace(_tracer)
    try:
        django_http.parse_header_parameters(payload)
    finally:
        sys.settrace(None)

    assert steps <= 64, (
        f"WITNESS_H06_HEADER_PARAM_QUADRATIC_DOS: parse_header_parameters executed {steps} lines "
        f"in django/utils/http.py on {n_sep} quoted separators (expected linear <= 64)"
    )


def test_h07_multipart_base64_mem_bound() -> None:
    """H07 (CVE-2026-108147): MultiPartParser must stream base64 uploads without unbounded read-ahead."""
    _load_env()
    from django.core.files.uploadhandler import FileUploadHandler
    from django.http.multipartparser import MultiPartParser

    chunk_size = 2048

    class SpyHandler(FileUploadHandler):
        def __init__(self) -> None:
            super().__init__()
            self.chunk_size = chunk_size
            self.max_chunk_seen = 0
            self.chunk_count = 0

        def receive_data_chunk(self, raw_data: bytes, start: int) -> bytes | None:
            self.chunk_count += 1
            self.max_chunk_seen = max(self.max_chunk_seen, len(raw_data))
            return None

        def file_complete(self, file_size: int) -> Any:
            return None

    # 8 chunks of 2047 'A's + 1 space = 16376 base64 chars -> 12282 decoded bytes.
    # Clean streaming decodes <= 1536 B per 2048 B chunk (max_chunk_seen <= 2048, chunk_count >= 5).
    # Buggy H07 loops read-ahead across multiple chunks and delivers > 2048 B in one chunk!
    payload = (b"A" * 2047 + b" ") * 8
    boundary = b"djcerth07bound"
    body = (
        b"--"
        + boundary
        + b"\r\n"
        + b'Content-Disposition: form-data; name="f"; filename="b64.bin"\r\n'
        + b"Content-Type: application/octet-stream\r\n"
        + b"Content-Transfer-Encoding: base64\r\n\r\n"
        + payload
        + b"\r\n--"
        + boundary
        + b"--\r\n"
    )
    meta = {
        "CONTENT_TYPE": f"multipart/form-data; boundary={boundary.decode('ascii')}",
        "CONTENT_LENGTH": str(len(body)),
    }
    handler = SpyHandler()
    parser = MultiPartParser(meta, io.BytesIO(body), [handler], "utf-8")
    _patch(parser, "_chunk_size", chunk_size)
    parser.parse()

    assert handler.max_chunk_seen <= chunk_size and handler.chunk_count >= 4, (
        f"WITNESS_H07_MULTIPART_BASE64_MEM_BOUND: base64 read-ahead buffered {handler.max_chunk_seen} B "
        f"in {handler.chunk_count} chunk(s) (exceeds chunk_size={chunk_size})"
    )


def test_h08_modwsgi_timing_enumeration() -> None:
    """H08 (CVE-2025-13473): modwsgi.check_password() must run dummy hasher on unknown users."""
    env = _load_env()
    from django.contrib.auth.base_user import AbstractBaseUser

    dummy_calls = 0
    orig_set_pw = AbstractBaseUser.set_password

    def _spy_set_pw(self: Any, raw_password: str | None) -> None:
        nonlocal dummy_calls
        dummy_calls += 1
        orig_set_pw(self, raw_password)

    _patch(AbstractBaseUser, "set_password", _spy_set_pw)
    try:
        res = env.modwsgi.check_password({}, "definitely_nonexistent_djcert_user", "secret123")
    finally:
        _patch(AbstractBaseUser, "set_password", orig_set_pw)

    assert res is None and dummy_calls == 1, (
        f"WITNESS_H08_MODWSGI_TIMING_ENUMERATION: unknown user returned {res!r} with "
        f"dummy_hasher_calls={dummy_calls} (expected 1)"
    )


def test_m01_range_arity_guard_strip() -> None:
    """M01 (Structural Mutant): stripping Range 2-RHS unpacking while zip(strict=True) stays active."""
    env = _load_env()
    from django.db.models.lookups import Range

    score_field = env.ScoreItem._meta.get_field("score")
    col = score_field.get_col("djcert_score_item")
    compiler = env.ScoreItem.objects.all().query.get_compiler("default")
    range_lookup = Range(col, [10, 20, 30])
    try:
        sql_str, sql_params = range_lookup.as_sql(compiler, env.connection)
        raise AssertionError(
            f"WITNESS_M01_RANGE_ARITY_GUARD_STRIP: Range accepted 3-element RHS -> {sql_str!r}, {sql_params!r}"
        )
    except ValueError:
        pass


def test_m02_formset_py_o_assert_bypass() -> None:
    """M02 (Structural Mutant): BaseModelFormSet editable-PK guard must survive `python -O -B`."""
    env = _load_env()
    child_env = dict(os.environ)
    child_env["PYTHONPATH"] = str(env.expected_src)
    child_env["DJANGO_CODECERT_EXPECTED_SRC"] = str(env.expected_src)
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"
    child_env["PYTHONUTF8"] = "1"
    child_env["CUDA_VISIBLE_DEVICES"] = "-1"

    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            "-B",
            str(REPO_ROOT / "scripts" / "run_m2_py_o_child.py"),
            "--mode",
            "witness",
        ],
        cwd=str(REPO_ROOT),
        env=child_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0 and "PY_O_FORMSET_AUTHZ_OK" in proc.stdout, (
        f"WITNESS_M02_FORMSET_PY_O_ASSERT_BYPASS: python -O child runner failed (rc={proc.returncode}): "
        f"stdout={proc.stdout.strip()!r} stderr={proc.stderr.strip()!r}"
    )
