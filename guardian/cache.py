"""Permission cache identity, generations and invalidation.

The cache keys in this module are deliberately boring data: a database alias,
the concrete content type id from that database, an object primary key, the
subject identity and a policy generation.  Every permission read path in
``guardian.core`` uses these helpers, so a single checker can safely move
between tenant databases and a stale prefetch cannot be mistaken for a fresh
read.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable
from functools import lru_cache
import threading
from typing import Any, NamedTuple, Protocol, runtime_checkable

from django.db import DEFAULT_DB_ALIAS, DatabaseError, router, transaction
from django.db.models import Model, QuerySet
from django.utils.encoding import force_str
from django.utils.module_loading import import_string

from guardian.conf import settings as guardian_settings


DISABLED_GENERATION: Hashable = 0
"""Generation value used when no generation policy is configured."""


class PermissionCacheKey(NamedTuple):
    """Identity of one cached permission set.

    ``content_type_id`` is the real ``ContentType`` row id from
    ``database_alias``.  It is not a model class, a proxy model, or an id
    borrowed from another database.
    """

    database_alias: str
    content_type_id: int
    object_pk: str
    subject_type: str
    subject_id: str
    generation: Hashable


@runtime_checkable
class PermissionCacheGenerationPolicy(Protocol):
    """Injectable generation reader.

    Implementations should return a cheap, stable value for
    ``database_alias``.  The value must change whenever permissions for that
    database may have changed.  An in-memory counter is provided for tests and
    single-process deployments; multi-process deployments should read a
    shared value (Redis, the application cache, or a database row).
    """

    enabled: bool

    def get_generation(self, database_alias: str) -> Hashable:
        ...

    def invalidate(self, database_alias: str) -> None:
        ...


class DisabledPermissionCacheGenerationPolicy:
    """No-op policy used when generation tracking is not configured."""

    enabled = False

    def get_generation(self, database_alias: str) -> Hashable:
        return DISABLED_GENERATION

    def invalidate(self, database_alias: str) -> None:
        return None


class InMemoryPermissionCacheGenerationPolicy:
    """Thread-safe process-local generation counter.

    This is useful for tests and single-process services.  It does not make
    invalidations visible to other worker processes; use a shared backend for
    that.
    """

    enabled = True

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._generations: dict[str, int] = {}

    def get_generation(self, database_alias: str) -> Hashable:
        with self._lock:
            return self._generations.get(database_alias, 0)

    def invalidate(self, database_alias: str) -> None:
        with self._lock:
            self._generations[database_alias] = self._generations.get(database_alias, 0) + 1


class CallableGenerationPolicy:
    """Adapter for projects that only want to inject a generation reader."""

    enabled = True

    def __init__(self, reader: Callable[[str], Hashable]) -> None:
        self._reader = reader

    def get_generation(self, database_alias: str) -> Hashable:
        return self._reader(database_alias)


def normalize_generation(value: Any) -> Hashable:
    """Make a provider's generation value usable as part of a cache key."""

    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


def get_object_alias(obj: Model | type[Model] | QuerySet, *, for_write: bool = False) -> str:
    """Return the database alias an object (or queryset) belongs to."""

    if isinstance(obj, QuerySet):
        if obj._db:
            return obj._db
        router_method = router.db_for_write if for_write else router.db_for_read
        return router_method(obj.model) or DEFAULT_DB_ALIAS

    alias = getattr(getattr(obj, "_state", None), "db", None)
    if alias:
        return alias

    model = obj if isinstance(obj, type) else type(obj)
    router_method = router.db_for_write if for_write else router.db_for_read
    return router_method(model) or DEFAULT_DB_ALIAS


def _identity_token(identity: Any) -> str:
    if isinstance(identity, QuerySet):
        pks = ",".join(sorted(force_str(pk) for pk in identity.values_list("pk", flat=True)))
        return f"{identity.model._meta.label_lower}:{pks}"
    if isinstance(identity, (list, tuple)):
        tokens = sorted(_identity_token(item) for item in identity)
        return "[" + ",".join(tokens) + "]"

    model = identity._meta.label_lower
    pk = getattr(identity, "pk", None)
    if pk is None:
        # Unsaved identities cannot be permission subjects, but keeping a
        # process-local token avoids collisions if a caller constructs one.
        pk = f"unsaved:{id(identity)}"
    return f"{model}:{force_str(pk)}"


def get_subject_identity(user: Any | None, group: Any | None) -> tuple[str, str]:
    """Return a stable, model-qualified subject identity."""

    if user is not None:
        return "user", _identity_token(user)
    if group is not None:
        return "group", _identity_token(group)
    return "none", "none"


class PermissionCacheStore(dict):
    """Dict-compatible cache store with per-alias generation metadata.

    ``_guardian_perms_cache`` used to be a plain dict.  Keeping this as a dict
    subclass preserves ``len()``, ``in`` and ``clear()`` behaviour while
    recording which (alias, generation) pair has already been fully
    prefetched.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._lock = threading.RLock()
        self._prefetched: set[tuple[str, Hashable]] = set()

    def is_prefetched(self, database_alias: str, generation: Hashable) -> bool:
        with self._lock:
            return (database_alias, normalize_generation(generation)) in self._prefetched

    def mark_prefetched(self, database_alias: str, generation: Hashable) -> None:
        with self._lock:
            self._prefetched.add((database_alias, normalize_generation(generation)))

    def clear(self) -> None:
        with self._lock:
            super().clear()
            self._prefetched.clear()

    def update(self, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        with self._lock:
            super().update(*args, **kwargs)

    def __setitem__(self, key: PermissionCacheKey, value: list[str]) -> None:  # type: ignore[override]
        with self._lock:
            super().__setitem__(key, value)

    def __delitem__(self, key: PermissionCacheKey) -> None:  # type: ignore[override]
        with self._lock:
            super().__delitem__(key)

    def publish(
        self,
        database_alias: str,
        generation: Hashable,
        entries: dict[PermissionCacheKey, list[str]],
    ) -> None:
        """Publish entries and drop older generations for this alias."""

        normalized = normalize_generation(generation)
        with self._lock:
            for key in list(self):
                if (
                    isinstance(key, PermissionCacheKey)
                    and key.database_alias == database_alias
                    and key.generation != normalized
                ):
                    del self[key]
            super().update(entries)
            self._prefetched.add((database_alias, normalized))


@lru_cache(maxsize=None)
def _load_policy_path(path: str) -> Any:
    value = import_string(path)
    return value() if isinstance(value, type) else value


@lru_cache(maxsize=None)
def _instantiate_policy_class(cls: type) -> Any:
    return cls()


def _resolve_policy(value: Any) -> Any:
    if isinstance(value, str):
        loaded = _load_policy_path(value)
        if callable(loaded) and not hasattr(loaded, "get_generation"):
            return CallableGenerationPolicy(loaded)
        return loaded
    if isinstance(value, type):
        return _instantiate_policy_class(value)
    if callable(value) and not hasattr(value, "get_generation"):
        return CallableGenerationPolicy(value)
    return value


def _configured_value(name: str, fallback_name: str) -> Any:
    """Read a live Django setting first, then guardian's startup snapshot.

    Django's ``override_settings`` replaces ``django.conf.settings`` but does
    not re-run ``guardian.conf.settings``.  Preferring the live attribute keeps
    both normal deployments and test overrides working; patching the guardian
    settings object still works when no Django attribute is defined.
    """

    from django.conf import settings as django_settings

    if hasattr(django_settings, fallback_name):
        return getattr(django_settings, fallback_name)
    return getattr(guardian_settings, name, None)


def get_generation_policy(policy: Any | None = None) -> Any | None:
    if policy is not None:
        return _resolve_policy(policy)

    configured = _configured_value(
        "PERMISSION_CACHE_GENERATION", "GUARDIAN_PERMISSION_CACHE_GENERATION"
    )
    if configured is None:
        return None
    return _resolve_policy(configured)


def generation_tracking_enabled(policy: Any | None = None) -> bool:
    resolved = get_generation_policy(policy)
    return resolved is not None and getattr(resolved, "enabled", True)


def get_generation(database_alias: str, *, policy: Any | None = None) -> Hashable:
    """Read the generation for ``database_alias``.

    With no configured policy this returns a constant and performs no I/O,
    preserving the historical cache performance characteristics.
    """

    resolved = get_generation_policy(policy)
    if resolved is None or not getattr(resolved, "enabled", True):
        return DISABLED_GENERATION
    return normalize_generation(resolved.get_generation(database_alias))


def _resolve_invalidator(value: Any) -> Callable[[str], None] | None:
    if value is None:
        return None
    if isinstance(value, str):
        value = _load_policy_path(value)
    if isinstance(value, type):
        value = _instantiate_policy_class(value)
    if hasattr(value, "invalidate"):
        return value.invalidate
    if callable(value):
        return value
    return None


def get_invalidator(*, invalidator: Any | None = None, policy: Any | None = None) -> Callable[[str], None] | None:
    """Resolve the invalidation callback.

    An explicitly configured invalidator wins.  Otherwise a generation policy
    object that implements ``invalidate(alias)`` is used.
    """

    if invalidator is not None:
        return _resolve_invalidator(invalidator)

    configured = _configured_value(
        "PERMISSION_CACHE_INVALIDATOR", "GUARDIAN_PERMISSION_CACHE_INVALIDATOR"
    )
    if configured is not None:
        return _resolve_invalidator(configured)

    resolved_policy = get_generation_policy(policy)
    if resolved_policy is not None and getattr(resolved_policy, "enabled", True):
        return _resolve_invalidator(resolved_policy)
    return None


def _already_scheduled(connection: Any, database_alias: str) -> bool:
    """Best-effort de-duplication of invalidations in one transaction.

    ``on_commit`` callbacks are removed by Django when an inner atomic block
    rolls back.  Looking at the callback list (instead of keeping a separate
    flag) means a later change in an outer transaction can schedule again.
    """

    for entry in getattr(connection, "run_on_commit", ()):  # Django <=5.1 uses 2-tuples
        func = entry[1] if len(entry) > 1 else entry[0]
        if getattr(func, "_guardian_invalidation_alias", None) == database_alias:
            return True
    return False


def schedule_permission_cache_invalidation(
    database_alias: str | None,
    *,
    reason: str | None = None,
    policy: Any | None = None,
    invalidator: Any | None = None,
    immediate: bool = False,
) -> None:
    """Publish a new generation, by default only after the transaction commits.

    Signal handlers call this function; they never call user code while a
    database write lock is held.  ``immediate=True`` is intended for explicit
    administrative flushes outside a transaction.
    """

    alias = database_alias or DEFAULT_DB_ALIAS
    callback = get_invalidator(invalidator=invalidator, policy=policy)
    if callback is None:
        return

    if immediate:
        callback(alias)
        return

    connection = transaction.get_connection(alias)
    if _already_scheduled(connection, alias):
        return

    def publish() -> None:
        callback(alias)

    # ``reason`` is intentionally not passed to user callbacks: keeping the
    # protocol single-argument makes it easy to implement and avoids coupling
    # business code to guardian internals.
    publish._guardian_invalidation_alias = alias  # type: ignore[attr-defined]
    transaction.on_commit(publish, using=alias)


def make_cache_key(
    database_alias: str,
    content_type_id: int,
    object_pk: Any,
    subject_type: str,
    subject_id: str,
    generation: Hashable,
) -> PermissionCacheKey:
    return PermissionCacheKey(
        database_alias=database_alias,
        content_type_id=content_type_id,
        object_pk=force_str(object_pk),
        subject_type=subject_type,
        subject_id=subject_id,
        generation=normalize_generation(generation),
    )


def _permission_models_for_cache() -> set[type[Model]]:
    from guardian.models import GroupObjectPermissionBase, UserObjectPermissionBase
    from guardian.utils import (
        get_direct_obj_perms_models,
        get_group_obj_perms_model,
        get_user_obj_perms_model,
    )

    user_model = get_user_obj_perms_model()
    group_model = get_group_obj_perms_model()
    models = {user_model, group_model}
    models.update(get_direct_obj_perms_models(UserObjectPermissionBase, user_model))
    models.update(get_direct_obj_perms_models(GroupObjectPermissionBase, group_model))
    return models


def _is_through_model(model: type[Model]) -> bool:
    return bool(model._meta.auto_created)


def connect_permission_cache_signals() -> None:
    """Connect invalidation hooks for all permission write paths."""

    from django.contrib.auth import get_user_model
    from django.db.models.signals import m2m_changed, post_delete, post_save, pre_delete

    from guardian.models import BaseObjectPermission

    def on_permission_changed(sender: type[Model], instance: Model, using: str | None = None, **kwargs: Any) -> None:
        alias = using or getattr(getattr(instance, "_state", None), "db", None)
        schedule_permission_cache_invalidation(alias, reason="permission_row")

    for model in _permission_models_for_cache():
        uid = f"guardian.permission_cache.{model._meta.label_lower}"
        post_save.connect(
            on_permission_changed,
            sender=model,
            dispatch_uid=f"{uid}.post_save",
            weak=False,
        )
        post_delete.connect(
            on_permission_changed,
            sender=model,
            dispatch_uid=f"{uid}.post_delete",
            weak=False,
        )

    def on_group_membership_changed(
        sender: type[Model],
        instance: Model,
        action: str = "",
        using: str | None = None,
        **kwargs: Any,
    ) -> None:
        if action in {"post_add", "post_remove", "post_clear"} or action == "":
            alias = using or getattr(getattr(instance, "_state", None), "db", None)
            schedule_permission_cache_invalidation(alias, reason="group_membership")

    user_model = get_user_model()
    through = getattr(getattr(user_model, "groups", None), "through", None)
    if through is not None:
        m2m_changed.connect(
            on_group_membership_changed,
            sender=through,
            dispatch_uid=f"guardian.permission_cache.{through._meta.label_lower}.m2m",
            weak=False,
        )
        post_save.connect(
            on_group_membership_changed,
            sender=through,
            dispatch_uid=f"guardian.permission_cache.{through._meta.label_lower}.post_save",
            weak=False,
        )
        post_delete.connect(
            on_group_membership_changed,
            sender=through,
            dispatch_uid=f"guardian.permission_cache.{through._meta.label_lower}.post_delete",
            weak=False,
        )

    def on_object_deleted(
        sender: type[Model],
        instance: Model,
        using: str | None = None,
        **kwargs: Any,
    ) -> None:
        # Permission rows get their own handlers above.  This receiver covers
        # the permission target itself, so deleting and re-creating an object
        # with the same primary key cannot reuse an old generation.
        if issubclass(sender, BaseObjectPermission) or _is_through_model(sender):
            return
        if not generation_tracking_enabled():
            return

        alias = using or getattr(getattr(instance, "_state", None), "db", None)
        if alias is None:
            alias = get_object_alias(instance, for_write=True)

        try:
            if _object_has_permission_rows(instance, alias):
                schedule_permission_cache_invalidation(alias, reason="object_delete")
        except DatabaseError:
            # A routing alias that does not carry guardian tables cannot have
            # a guardian cache to invalidate.
            return

    pre_delete.connect(
        on_object_deleted,
        dispatch_uid="guardian.permission_cache.object_pre_delete",
        weak=False,
    )


def _object_has_permission_rows(instance: Model, database_alias: str) -> bool:
    from guardian.models import BaseObjectPermission
    from guardian.ctypes import get_content_type_for_alias

    ctype = get_content_type_for_alias(instance, database_alias)
    concrete_model = instance._meta.concrete_model

    for model in _permission_models_for_cache():
        if not issubclass(model, BaseObjectPermission):
            continue
        manager = model.objects.using(database_alias)
        if model.objects.is_generic():
            if manager.filter(content_type_id=ctype.pk, object_pk=force_str(instance.pk)).exists():
                return True
            continue

        try:
            target_model = model._meta.get_field("content_object").remote_field.model
        except Exception:
            continue
        if target_model._meta.concrete_model is not concrete_model:
            continue
        if manager.filter(content_object_id=instance.pk).exists():
            return True
    return False
