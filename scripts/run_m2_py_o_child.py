#!/usr/bin/env python3
"""Clean `python -O` (`__debug__ == False`) Child Subprocess Runner for H04/M02.

Invoked strictly with `python -O -B scripts/run_m2_py_o_child.py` so CPython strips every
`assert` statement at bytecode compilation, verifying that `django/forms/models.py`
`BaseModelFormSet.save_existing_objects()` blocks forged out-of-queryset editable PKs
without relying on stripped `assert` checks.

Per `python_harness_patterns.md`, this module NEVER uses `assert` for `__debug__` or
origin-lock enforcement (`-O` would silently strip it).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")


def _bootstrap_django() -> Any:
    if __debug__:
        raise RuntimeError("Expected python -O (__debug__ == False)")
    expected_env = os.environ.get("DJANGO_CODECERT_EXPECTED_SRC", "").strip()
    if not expected_env:
        raise RuntimeError("Missing DJANGO_CODECERT_EXPECTED_SRC environment variable")
    expected_src = Path(expected_env).resolve()
    if not (expected_src / "django" / "__init__.py").is_file():
        raise RuntimeError(f"Expected Django source missing at {expected_src}")

    if str(expected_src) not in sys.path:
        sys.path.insert(0, str(expected_src))

    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    import django

    actual = Path(django.__file__).resolve()
    if not actual.is_relative_to(expected_src):
        raise RuntimeError(f"Origin lock violation: {actual} not under {expected_src}")
    if django.get_version() != "6.1.4":
        raise RuntimeError(f"Expected Django 6.1.4, got {django.get_version()!r}")

    from harness.django_env import load_django_env

    return load_django_env()


def eval_formset_case(env: Any, submitted_pk: int, qs_min: int, qs_max: int) -> bool:
    """Drive live `BaseModelFormSet.save_existing_objects()` on an editable-PK model.

    Returns True iff the submitted PK caused a live database mutation (delete or update)
    on `EditableItem(code=str(submitted_pk))`.
    """
    from django.forms import modelformset_factory

    EditableItem = env.EditableItem
    EditableItem.objects.all().delete()

    # Populate authorized queryset [qs_min, qs_max] and target out-of-queryset PK if needed
    for pk_val in range(qs_min, qs_max + 1):
        EditableItem.objects.create(code=str(pk_val), title=f"auth_{pk_val}")
    if submitted_pk < qs_min or submitted_pk > qs_max:
        EditableItem.objects.create(code=str(submitted_pk), title=f"secret_{submitted_pk}")

    auth_codes = [str(pk_val) for pk_val in range(qs_min, qs_max + 1)]
    qs = EditableItem.objects.filter(code__in=auth_codes).order_by("code")
    FormSet = modelformset_factory(
        EditableItem,
        fields=["code", "title"],
        extra=0,
        can_delete=True,
    )

    pk_str = str(submitted_pk)
    in_qs = qs_min <= submitted_pk <= qs_max
    if in_qs:
        # Legitimate update of an authorized row inside the initial queryset
        post_data = {
            "form-TOTAL_FORMS": "1",
            "form-INITIAL_FORMS": "1",
            "form-MIN_NUM_FORMS": "0",
            "form-MAX_NUM_FORMS": "1000",
            "form-0-code": pk_str,
            "form-0-title": f"updated_{pk_str}",
        }
        fs = FormSet(post_data, queryset=EditableItem.objects.filter(code=pk_str))
        if not fs.is_valid():
            return False
        fs.save()
        refreshed = EditableItem.objects.get(code=pk_str)
        return bool(refreshed.title == f"updated_{pk_str}")

    # Forged cross-queryset DELETE targeting out-of-queryset editable PK (CVE-2026-87975 vector)
    post_data = {
        "form-TOTAL_FORMS": "1",
        "form-INITIAL_FORMS": "1",
        "form-MIN_NUM_FORMS": "0",
        "form-MAX_NUM_FORMS": "1000",
        "form-0-code": pk_str,
        "form-0-title": f"forged_{pk_str}",
        "form-0-DELETE": "on",
    }
    fs = FormSet(post_data, queryset=qs)
    fs.is_valid()
    fs.save_existing_objects(commit=True)
    still_exists = EditableItem.objects.filter(code=pk_str).exists()
    return bool(not still_exists)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run M02/H04 python -O BaseModelFormSet child")
    parser.add_argument("--mode", required=True, choices=("parity", "witness"))
    parser.add_argument("--vectors-json", default="[]")
    args = parser.parse_args()

    env = _bootstrap_django()

    if args.mode == "witness":
        mutated_out_of_qs = eval_formset_case(env, submitted_pk=999, qs_min=10, qs_max=20)
        if mutated_out_of_qs:
            print("BYPASS_FORMSET_PY_O_IDOR")
            return 10
        mutated_in_qs = eval_formset_case(env, submitted_pk=10, qs_min=10, qs_max=20)
        if not mutated_in_qs:
            print("UNEXPECTED_AUTHORIZED_SAVE_BLOCKED")
            return 11
        print("PY_O_FORMSET_AUTHZ_OK")
        return 0

    vecs: list[dict[str, Any]] = json.loads(args.vectors_json)
    out: dict[str, bool] = {}
    for v in vecs:
        p = v["params"]
        out[str(v["vector_id"])] = eval_formset_case(
            env,
            submitted_pk=int(p["submitted_pk"]),
            qs_min=int(p["qs_min_pk"]),
            qs_max=int(p["qs_max_pk"]),
        )
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
