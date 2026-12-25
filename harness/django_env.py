"""Origin-locked read-only Django 6.1.4 runtime bootstrap for CPython 3.14 parity and witnesses.

Enforces fail-closed `Path(django.__file__).resolve().is_relative_to(EXPECTED_SRC)` so ambient
site-packages wheels can never mask `third_party/django`, configures in-memory SQLite (`:memory:`),
and provisions live Django ORM models (`Author`, `ScoreItem`, `EditableItem`, `auth.User`).
"""

from __future__ import annotations

import os
import sys
import types
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent

_BOOTSTRAPPED: Any = None


def resolve_expected_src() -> Path:
    env_src = os.environ.get("DJANGO_CODECERT_EXPECTED_SRC", "").strip()
    if env_src:
        return Path(env_src).resolve()
    return (REPO_ROOT / "third_party" / "django").resolve()


def load_django_env() -> Any:
    """Import pinned `third_party/django`, assert origin lock, configure SQLite `:memory:` DB."""
    global _BOOTSTRAPPED
    if _BOOTSTRAPPED is not None:
        return _BOOTSTRAPPED

    expected_src = resolve_expected_src()
    if not (expected_src / "django" / "__init__.py").is_file():
        raise RuntimeError(f"Missing pinned Django source tree at {expected_src}")

    src_str = str(expected_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)

    import django
    from django.conf import settings

    actual_init = Path(django.__file__).resolve()
    if not actual_init.is_relative_to(expected_src):
        raise RuntimeError(
            f"Origin lock violation: django imported from {actual_init}, expected under {expected_src}"
        )
    if django.get_version() != "6.1.4":
        raise RuntimeError(f"Expected Django 6.1.4, got {django.get_version()!r}")

    if not settings.configured:
        settings.configure(
            DEBUG=False,
            SECRET_KEY="django-codecert-deterministic-offline-key-v1",
            ALLOWED_HOSTS=["example.com", "testserver", "localhost", "127.0.0.1"],
            INSTALLED_APPS=[
                "django.contrib.contenttypes",
                "django.contrib.auth",
            ],
            DATABASES={
                "default": {
                    "ENGINE": "django.db.backends.sqlite3",
                    "NAME": ":memory:",
                }
            },
            CACHES={
                "default": {
                    "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
                    "LOCATION": "django-codecert-cache",
                }
            },
            PASSWORD_HASHERS=[
                "django.contrib.auth.hashers.PBKDF2PasswordHasher",
            ],
            USE_I18N=False,
            USE_TZ=False,
            DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
            FILE_UPLOAD_MAX_MEMORY_SIZE=4096,
            DATA_UPLOAD_MAX_MEMORY_SIZE=2621440,
            MIDDLEWARE=[],
        )
        django.setup()

    from django.contrib.auth import get_user_model
    from django.contrib.auth.handlers import modwsgi
    from django.core.management import call_command
    from django.db import connection, models

    call_command("migrate", "contenttypes", verbosity=0, interactive=False)
    call_command("migrate", "auth", verbosity=0, interactive=False)

    class Author(models.Model):
        name = models.CharField(max_length=64)

        class Meta:
            app_label = "auth"
            db_table = "djcert_author"

    class ScoreItem(models.Model):
        label = models.CharField(max_length=64)
        score = models.IntegerField()
        author = models.ForeignKey(Author, on_delete=models.CASCADE, related_name="items")

        class Meta:
            app_label = "auth"
            db_table = "djcert_score_item"

    class EditableItem(models.Model):
        code = models.CharField(primary_key=True, max_length=32)
        title = models.CharField(max_length=64)

        class Meta:
            app_label = "auth"
            db_table = "djcert_editable_item"

    author_cls: Any = cast(Any, Author)
    score_cls: Any = cast(Any, ScoreItem)
    editable_cls: Any = cast(Any, EditableItem)

    existing_tables = set(connection.introspection.table_names())
    with connection.schema_editor() as editor:
        for mdl in (author_cls, score_cls, editable_cls):
            if mdl._meta.db_table not in existing_tables:
                editor.create_model(mdl)

    # Seed base ORM rows once for live Range/In/FilteredRelation queries
    if not author_cls.objects.exists():
        a1 = author_cls.objects.create(name="alice")
        a2 = author_cls.objects.create(name="bob")
        for idx in range(1, 11):
            score_cls.objects.create(
                label=f"item_{idx}",
                score=idx * 10,
                author=a1 if idx % 2 == 1 else a2,
            )

    _BOOTSTRAPPED = types.SimpleNamespace(
        django=django,
        expected_src=expected_src,
        actual_init=actual_init,
        Author=author_cls,
        ScoreItem=score_cls,
        EditableItem=editable_cls,
        UserModel=get_user_model(),
        modwsgi=modwsgi,
        connection=connection,
    )
    return _BOOTSTRAPPED
