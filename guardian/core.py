from collections.abc import Iterable
from itertools import chain
from typing import Any

from django.contrib.auth.models import Permission
from django.db.models import Model
from django.db.models.query import QuerySet
from django.utils.encoding import force_str

from guardian.cache import (
    PermissionCacheKey,
    PermissionCacheStore,
    generation_tracking_enabled,
    get_generation,
    get_object_alias,
    get_subject_identity,
    make_cache_key,
    normalize_generation,
)
from guardian.conf import settings as guardian_settings
from guardian.ctypes import get_content_type_for_alias
from guardian.utils import get_group_obj_perms_model, get_identity, get_user_obj_perms_model


def _get_pks_model_and_ctype(objects, alias: str | None = None):
    """Return primary keys, model, content type and database alias.

    The content type is resolved against the object's database, not the
    process default.  All primary keys are normalised to strings so integer,
    UUID, text and other primary key types share one cache-key shape.
    """

    if isinstance(objects, QuerySet):
        alias = alias or objects.db
        model = objects.model
        pks = [force_str(pk) for pk in objects.values_list("pk", flat=True)]
    else:
        objects = list(objects)
        if not objects:
            return [], None, None, alias
        model = type(objects[0])
        alias = alias or get_object_alias(objects[0])
        pks = [force_str(obj.pk) for obj in objects]

    ctype = get_content_type_for_alias(model, alias)
    return pks, model, ctype, alias


def _iter_prefetch_groups(objects):
    """Yield homogeneous (objects, alias, model) groups.

    A QuerySet is already bound to one database.  Lists are grouped so the
    same checker can prefetch identical primary keys from several tenant
    databases without merging them.
    """

    if isinstance(objects, QuerySet):
        yield objects, objects.db, objects.model
        return

    grouped: dict[tuple[str, type[Model]], list[Model]] = {}
    for obj in objects:
        grouped.setdefault((get_object_alias(obj), type(obj)), []).append(obj)
    for (alias, model), group in grouped.items():
        yield group, alias, model


class ObjectPermissionChecker:
    """Generic object permissions checker class being the heart of `django-guardian`.

    Note:
       Once checked for a single object, permissions are stored, and we don't hit
       the database again if another check is called for this object. This is great
       for templates, views or other request-based checks (assuming we don't
       have hundreds of permissions on a single object as we fetch all
       permissions for checked object).

       if we call `has_perm` for perm1/object1, then we
       change permission state and call `has_perm` again for same
       perm1/object1 on the same instance of ObjectPermissionChecker we won't see a
       difference as permissions are already fetched and stored within the cache
       dictionary.  Configure a permission-cache generation policy to make
       committed permission changes publish a new generation and bypass old
       entries.
    """

    def __init__(
        self,
        user_or_group: Model | None = None,
        *,
        generation_policy: Any | None = None,
        invalidator: Any | None = None,
    ) -> None:
        """Constructor for ObjectPermissionChecker.

        Parameters:
            user_or_group (User, AnonymousUser, Group): The user or group to check permissions for.
            generation_policy: Optional per-checker generation policy.  When
                omitted, ``GUARDIAN_PERMISSION_CACHE_GENERATION`` is used.
            invalidator: Optional per-checker invalidation callback.  Signals
                use the global configuration; this is primarily useful for
                embedding or tests.
        """
        self.user, self.group = get_identity(user_or_group)  # type: ignore[arg-type] # None is not allowed
        self._obj_perms_cache: dict[PermissionCacheKey, list[str]] = {}
        self._generation_policy = generation_policy
        self._invalidator = invalidator
        self._subject_type, self._subject_id = get_subject_identity(self.user, self.group)

    def _generation_for(self, alias: str):
        return get_generation(alias, policy=self._generation_policy)

    def _make_key(self, alias: str, ctype_id: int, pk: Any, generation) -> PermissionCacheKey:
        return make_cache_key(
            database_alias=alias,
            content_type_id=ctype_id,
            object_pk=pk,
            subject_type=self._subject_type,
            subject_id=self._subject_id,
            generation=generation,
        )

    def _generation_is_current(self, alias: str, generation) -> bool:
        if not generation_tracking_enabled(self._generation_policy):
            return True
        return self._generation_for(alias) == normalize_generation(generation)

    def has_perm(self, perm: str, obj: Model) -> bool:
        """Checks if user/group has the specified permission for the given object.

        Parameters:
            perm (str): permission as string, may or may not contain app_label
                prefix (if not prefixed, we grab app_label from `obj`)
            obj (Model): Django model instance for which permission should be checked

        Returns:
            True if user/group has the permission, False otherwise
        """
        if self.user and not self.user.is_active:
            return False
        elif self.user and self.user.is_superuser:
            return True
        if "." in perm:
            _, perm = perm.split(".", 1)
        return perm in self.get_perms(obj)

    def get_group_filters(self, obj, alias: str | None = None):
        alias = alias or get_object_alias(obj)
        ctype = get_content_type_for_alias(obj, alias)
        model = get_group_obj_perms_model(obj)
        related_name = model.permission.field.related_query_name()

        if self.user:
            group_filters = {f"{related_name}__group__in": self.user.groups.using(alias).all()}
        else:
            group_filters = {f"{related_name}__group": self.group}

        if model.objects.is_generic():
            group_filters.update(
                {
                    "%s__content_type" % related_name: ctype,
                    "%s__object_pk" % related_name: force_str(obj.pk),
                }
            )
        else:
            group_filters["%s__content_object" % related_name] = obj

        return group_filters

    def get_user_filters(self, obj: Model, alias: str | None = None):
        alias = alias or get_object_alias(obj)
        ctype = get_content_type_for_alias(obj, alias)
        model = get_user_obj_perms_model(obj)
        related_name = model.permission.field.related_query_name()  # type: ignore[attr-defined]

        user_filters = {f"{related_name}__user": self.user}

        if model.objects.is_generic():  # type: ignore[attr-defined]
            user_filters.update(
                {
                    "%s__content_type" % related_name: ctype,
                    "%s__object_pk" % related_name: force_str(obj.pk),
                }
            )
        else:
            user_filters["%s__content_object" % related_name] = obj

        return user_filters

    def get_user_perms(self, obj: Model) -> QuerySet[str]:
        if self.user and not self.user.is_active:
            return Permission.objects.none().values_list("codename", flat=True)

        alias = get_object_alias(obj)
        ctype = get_content_type_for_alias(obj, alias)

        perms_qs = Permission.objects.using(alias).filter(content_type=ctype)
        user_filters = self.get_user_filters(obj, alias=alias)
        user_perms_qs = perms_qs.filter(**user_filters)
        user_perms: QuerySet[str] = user_perms_qs.values_list("codename", flat=True)

        return user_perms

    def get_group_perms(self, obj: Model) -> QuerySet[str]:
        if self.user and not self.user.is_active:
            return Permission.objects.none().values_list("codename", flat=True)

        alias = get_object_alias(obj)
        ctype = get_content_type_for_alias(obj, alias)

        perms_qs = Permission.objects.using(alias).filter(content_type=ctype)
        group_filters = self.get_group_filters(obj, alias=alias)
        group_perms_qs = perms_qs.filter(**group_filters)
        group_perms: QuerySet[str] = group_perms_qs.values_list("codename", flat=True)

        return group_perms

    def get_perms(self, obj: Model) -> list[str]:
        """Get a list of permissions for the given object.

        Parameters:
            obj (Model): Django model instance for which permission should be checked.

        Returns:
            list of codenames for all permissions for given `obj`.
        """
        if self.user and not self.user.is_active:
            return []

        alias = get_object_alias(obj)
        ctype = get_content_type_for_alias(obj, alias)
        generation = self._generation_for(alias)
        key = self._make_key(alias, ctype.pk, obj.pk, generation)
        is_superuser = bool(self.user and self.user.is_superuser)

        # Superusers have every permission, so the prefetch cache (which only
        # holds explicitly assigned permissions) is not used for them.
        if guardian_settings.AUTO_PREFETCH and not is_superuser:
            self._prefetch_cache(alias=alias, generation=generation)

        if key not in self._obj_perms_cache:
            if is_superuser:
                perms: list[str] = list(
                    Permission.objects.using(alias)
                    .filter(content_type=ctype)
                    .values_list("codename", flat=True)
                )
            # If auto-prefetching enabled, do not hit the database
            elif guardian_settings.AUTO_PREFETCH:
                return []
            elif self.user:
                # Query user and group permissions separately and then combine
                # the results to avoid a slow query
                user_perms = self.get_user_perms(obj)
                group_perms = self.get_group_perms(obj)
                perms = list(set(chain(user_perms, group_perms)))  # type: ignore[no-redef]
            else:
                perms = list(set(self.get_group_perms(obj)))  # type: ignore[no-redef]
            self._obj_perms_cache[key] = perms
        return self._obj_perms_cache[key]

    def get_local_cache_key(self, obj: Model) -> PermissionCacheKey:
        """Returns the fully-qualified cache key for `obj`."""
        alias = get_object_alias(obj)
        ctype = get_content_type_for_alias(obj, alias)
        return self._make_key(alias, ctype.pk, obj.pk, self._generation_for(alias))

    def prefetch_perms(self, objects: Iterable[Model]):
        """Prefetches the permissions for objects in `objects` and puts them in the cache.

        Parameters:
            objects (list[Model]): Iterable of Django model objects.
        """
        if self.user and not self.user.is_active:
            return []

        for group, alias, model in _iter_prefetch_groups(objects):
            self._prefetch_group(group, alias, model)
        return True

    def _prefetch_group(self, objects: Iterable[Model], alias: str, model: type[Model]) -> None:
        pks, model, ctype, alias = _get_pks_model_and_ctype(objects, alias=alias)
        if not pks or ctype is None:
            return

        generation = self._generation_for(alias)
        keys = {self._make_key(alias, ctype.pk, pk, generation): [] for pk in pks}

        if self.user and self.user.is_superuser:
            perms: Iterable = list(
                Permission.objects.using(alias)
                .filter(content_type=ctype)
                .values_list("codename", flat=True)
            )
            for key in keys:
                keys[key] = list(perms)
            self._publish_local_prefetch(alias, generation, keys)
            return

        if self.user:
            group_filters = {"group__in": self.user.groups.using(alias).all()}
        else:
            group_filters = {"group": self.group}

        group_model = get_group_obj_perms_model(model)
        if group_model.objects.is_generic():  # type: ignore[attr-defined]
            group_filters.update(
                {
                    "content_type": ctype,
                    "object_pk__in": pks,
                }
            )
        else:
            group_filters.update({"content_object_id__in": pks})

        if self.user:
            user_model = get_user_obj_perms_model(model)
            user_filters = {
                "user": self.user,
            }

            if user_model.objects.is_generic():
                user_filters.update({"content_type": ctype, "object_pk__in": pks})
            else:
                user_filters.update({"content_object_id__in": pks})

            # Query user and group permissions separately and then combine
            # the results to avoid a slow query
            user_perms_qs = (
                user_model.objects.using(alias).filter(**user_filters).select_related("permission")
            )
            group_perms_qs = (
                group_model.objects.using(alias).filter(**group_filters).select_related("permission")
            )
            perms = chain(user_perms_qs, group_perms_qs)
        else:
            perms = (
                group_model.objects.using(alias)
                .filter(**group_filters)
                .select_related("permission")
            )

        for perm in perms:
            if type(perm).objects.is_generic():
                ctype_id = perm.content_type_id
                object_pk = perm.object_pk
            else:
                ctype_id = perm.permission.content_type_id
                object_pk = perm.content_object_id

            key = self._make_key(alias, ctype_id, object_pk, generation)
            keys.setdefault(key, []).append(perm.permission.codename)

        self._publish_local_prefetch(alias, generation, keys)

    def _publish_local_prefetch(
        self,
        alias: str,
        generation,
        entries: dict[PermissionCacheKey, list[str]],
    ) -> bool:
        """Publish into this checker's private cache.

        If a revocation committed while the query was running, the prefetch
        belongs to an obsolete generation.  Dropping it prevents a late
        prefetch from overwriting or shadowing newer entries.
        """
        if not self._generation_is_current(alias, generation):
            return False
        self._obj_perms_cache.update(entries)
        return True

    def _prefetch_cache(self, alias: str | None = None, generation=None):
        obj = self.user if self.user else self.group
        alias = alias or get_object_alias(obj)
        if generation is None:
            generation = self._generation_for(alias)
        generation = normalize_generation(generation)

        store = getattr(obj, "_guardian_perms_cache", None)
        if not isinstance(store, PermissionCacheStore):
            store = PermissionCacheStore()
            setattr(obj, "_guardian_perms_cache", store)

        if store.is_prefetched(alias, generation):
            self._obj_perms_cache = store
            return

        entries = self._query_all_perms(alias, generation)
        if self._publish_prefetch_entries(store, alias, generation, entries):
            self._obj_perms_cache = store

    def _query_all_perms(
        self, alias: str, generation
    ) -> dict[PermissionCacheKey, list[str]]:
        from guardian.models import GroupObjectPermissionBase, UserObjectPermissionBase
        from guardian.utils import get_direct_obj_perms_models

        UserObjectPermission = get_user_obj_perms_model()
        GroupObjectPermission = get_group_obj_perms_model()
        direct_user_models = get_direct_obj_perms_models(UserObjectPermissionBase, UserObjectPermission)
        direct_group_models = get_direct_obj_perms_models(GroupObjectPermissionBase, GroupObjectPermission)

        if self.user:
            querysets = (
                [UserObjectPermission.objects.using(alias).filter(user=self.user)]
                + [model.objects.using(alias).filter(user=self.user) for model in direct_user_models]
                + [GroupObjectPermission.objects.using(alias).filter(group__user=self.user)]
                + [model.objects.using(alias).filter(group__user=self.user) for model in direct_group_models]
            )
        else:
            querysets = [GroupObjectPermission.objects.using(alias).filter(group=self.group)] + [
                model.objects.using(alias).filter(group=self.group) for model in direct_group_models
            ]

        entries: dict[PermissionCacheKey, list[str]] = {}
        for queryset in querysets:
            model = queryset.model
            if model.objects.is_generic():
                rows = queryset.values_list(
                    "content_type_id", "object_pk", "permission__codename"
                )
            else:
                rows = queryset.values_list(
                    "permission__content_type_id", "content_object_id", "permission__codename"
                )
            for ctype_id, object_pk, codename in rows:
                key = self._make_key(alias, ctype_id, object_pk, generation)
                entries.setdefault(key, []).append(codename)
        return entries

    def _publish_prefetch_entries(
        self,
        store: PermissionCacheStore,
        alias: str,
        generation,
        entries: dict[PermissionCacheKey, list[str]],
    ) -> bool:
        """Publish AUTO_PREFETCH results into the shared subject store.

        This is a separate method so a prefetch that started before a commit
        can be observed (and tested) while it is in flight.  It re-checks the
        generation immediately before replacing the shared entries.
        """
        if not self._generation_is_current(alias, generation):
            return False
        store.publish(alias, generation, entries)
        return True

    @staticmethod
    def _init_obj_prefetch_cache(obj, *querysets, alias: str | None = None):
        """Compatibility helper for older callers.

        New code should use ``_query_all_perms``; this wrapper keeps the
        historical return shape while using alias-qualified keys.
        """
        user, group = get_identity(obj)
        subject_type, subject_id = get_subject_identity(user, group)
        alias = alias or get_object_alias(obj)
        generation = get_generation(alias)
        cache: dict[PermissionCacheKey, list[str]] = {}
        for qs in querysets:
            model = qs.model
            if model.objects.is_generic():
                rows = qs.values_list("content_type_id", "object_pk", "permission__codename")
            else:
                rows = (
                    (ctype_id, force_str(object_pk), codename)
                    for ctype_id, object_pk, codename in qs.values_list(
                        "permission__content_type_id", "content_object_id", "permission__codename"
                    )
                )
            for ctype_id, object_pk, codename in rows:
                key = make_cache_key(
                    alias, ctype_id, object_pk, subject_type, subject_id, generation
                )
                cache.setdefault(key, []).append(codename)
        obj._guardian_perms_cache = cache
        return obj, cache
