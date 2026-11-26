import threading
from unittest import mock

from django.apps import apps as django_apps
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser, Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.core.cache import cache
from django.db import connection, connections, transaction
from django.test import TransactionTestCase
from django.test.utils import CaptureQueriesContext

from guardian.cache import (
    InMemoryPermissionCacheGenerationPolicy,
    PermissionCacheKey,
    get_generation,
)
from guardian.conf import settings as guardian_settings
from guardian.core import ObjectPermissionChecker
from guardian.models import GroupObjectPermission, UserObjectPermission
from guardian.shortcuts import assign_perm, remove_perm
from guardian.testapp.models import (
    CharPKModel,
    Post,
    Project,
    ProjectUserObjectPermission,
    UUIDPKModel,
)

User = get_user_model()


class PermissionCacheTestCase(TransactionTestCase):
    databases = {"default", "tenant"}

    def setUp(self):
        super().setUp()
        self.policy = InMemoryPermissionCacheGenerationPolicy()
        self.policy_patcher = mock.patch.object(
            guardian_settings, "PERMISSION_CACHE_GENERATION", self.policy
        )
        self.invalidator_patcher = mock.patch.object(
            guardian_settings, "PERMISSION_CACHE_INVALIDATOR", None
        )
        self.policy_patcher.start()
        self.invalidator_patcher.start()
        self.addCleanup(self.policy_patcher.stop)
        self.addCleanup(self.invalidator_patcher.stop)
        cache.clear()

    def make_twin_records(self):
        records = {}
        for alias in ("default", "tenant"):
            user = User.objects.using(alias).create(
                pk=41, username=f"same-user-{alias}", is_active=True
            )
            group = Group.objects.using(alias).create(pk=7, name=f"same-group-{alias}")
            post = Post.objects.using(alias).create(pk=99, title=f"same-post-{alias}")
            project = Project.objects.using(alias).create(
                pk=123, name=f"same-project-{alias}"
            )
            user.groups.add(group)
            records[alias] = {
                "user": user,
                "group": group,
                "post": post,
                "project": project,
            }
        return records

    def test_identical_ids_are_isolated_through_orm_paths(self):
        records = self.make_twin_records()

        assign_perm(
            "change_post", records["default"]["group"], records["default"]["post"]
        )
        assign_perm(
            "change_project",
            records["default"]["user"],
            records["default"]["project"],
        )

        self.assertEqual(GroupObjectPermission.objects.using("default").count(), 1)
        self.assertEqual(GroupObjectPermission.objects.using("tenant").count(), 0)
        self.assertEqual(ProjectUserObjectPermission.objects.using("default").count(), 1)
        self.assertEqual(ProjectUserObjectPermission.objects.using("tenant").count(), 0)

        # One checker is deliberately reused across both databases.  The same
        # user pk, group pk, object pk and numeric content-type ids exist in
        # both databases, so only the alias can keep these entries apart.
        checker = ObjectPermissionChecker(records["default"]["user"])
        self.assertTrue(checker.has_perm("change_post", records["default"]["post"]))
        self.assertFalse(checker.has_perm("change_post", records["tenant"]["post"]))
        self.assertTrue(checker.has_perm("change_project", records["default"]["project"]))
        self.assertFalse(checker.has_perm("change_project", records["tenant"]["project"]))

        checker.prefetch_perms(
            [
                records["default"]["post"],
                records["tenant"]["post"],
                records["default"]["project"],
                records["tenant"]["project"],
            ]
        )
        self.assertTrue(checker.has_perm("change_post", records["default"]["post"]))
        self.assertFalse(checker.has_perm("change_post", records["tenant"]["post"]))
        self.assertTrue(checker.has_perm("change_project", records["default"]["project"]))
        self.assertFalse(checker.has_perm("change_project", records["tenant"]["project"]))

        # Now grant the same-looking permissions in the tenant database and
        # revoke the default ones.  Reusing the checker must follow each alias.
        assign_perm(
            "change_post", records["tenant"]["group"], records["tenant"]["post"]
        )
        assign_perm(
            "change_project",
            records["tenant"]["user"],
            records["tenant"]["project"],
        )
        remove_perm(
            "change_post", records["default"]["group"], records["default"]["post"]
        )
        remove_perm(
            "change_project",
            records["default"]["user"],
            records["default"]["project"],
        )

        self.assertFalse(checker.has_perm("change_post", records["default"]["post"]))
        self.assertTrue(checker.has_perm("change_post", records["tenant"]["post"]))
        self.assertFalse(checker.has_perm("change_project", records["default"]["project"]))
        self.assertTrue(checker.has_perm("change_project", records["tenant"]["project"]))

    def test_group_permission_revocation_invalidates_autoprefetch(self):
        user = User.objects.create(username="member", is_active=True)
        group = Group.objects.create(name="staff")
        user.groups.add(group)
        post = Post.objects.create(title="locked")
        assign_perm("change_post", group, post)

        with mock.patch.object(guardian_settings, "AUTO_PREFETCH", True):
            checker = ObjectPermissionChecker(user)
            self.assertTrue(checker.has_perm("change_post", post))
            self.assertTrue(hasattr(user, "_guardian_perms_cache"))
            old_generation = self.policy.get_generation("default")

            # Inside the transaction the committed state is still the old
            # state.  The generation must not be published yet.
            with transaction.atomic():
                remove_perm("change_post", group, post)
                self.assertEqual(self.policy.get_generation("default"), old_generation)
                self.assertTrue(checker.has_perm("change_post", post))

            self.assertGreater(self.policy.get_generation("default"), old_generation)
            self.assertFalse(checker.has_perm("change_post", post))

    def test_revocation_rollback_does_not_publish_a_generation(self):
        user = User.objects.create(username="rollback-member", is_active=True)
        group = Group.objects.create(name="rollback-staff")
        user.groups.add(group)
        post = Post.objects.create(title="rollback-post")
        assign_perm("change_post", group, post)

        with mock.patch.object(guardian_settings, "AUTO_PREFETCH", True):
            checker = ObjectPermissionChecker(user)
            self.assertTrue(checker.has_perm("change_post", post))
            before = self.policy.get_generation("default")

            with self.assertRaises(RuntimeError):
                with transaction.atomic():
                    remove_perm("change_post", group, post)
                    self.assertEqual(self.policy.get_generation("default"), before)
                    raise RuntimeError("roll back")

            self.assertEqual(self.policy.get_generation("default"), before)
            self.assertTrue(checker.has_perm("change_post", post))

    def test_group_membership_changes_invalidate_in_the_same_boundary(self):
        user = User.objects.create(username="membership-user", is_active=True)
        group = Group.objects.create(name="membership-group")
        user.groups.add(group)
        post = Post.objects.create(title="membership-post")
        assign_perm("change_post", group, post)

        with mock.patch.object(guardian_settings, "AUTO_PREFETCH", True):
            checker = ObjectPermissionChecker(user)
            self.assertTrue(checker.has_perm("change_post", post))

            with transaction.atomic():
                user.groups.remove(group)
            self.assertFalse(checker.has_perm("change_post", post))

            with transaction.atomic():
                user.groups.add(group)
            self.assertTrue(checker.has_perm("change_post", post))

    def test_bulk_assign_invalidates_even_though_bulk_create_skips_post_save(self):
        user = User.objects.create(username="bulk-user", is_active=True)
        post = Post.objects.create(title="bulk-post")

        with mock.patch.object(guardian_settings, "AUTO_PREFETCH", True):
            checker = ObjectPermissionChecker(user)
            self.assertFalse(checker.has_perm("change_post", post))
            before = self.policy.get_generation("default")

            with transaction.atomic():
                UserObjectPermission.objects.bulk_assign_perm(
                    "change_post", user, [post]
                )

            self.assertGreater(self.policy.get_generation("default"), before)
            self.assertTrue(checker.has_perm("change_post", post))

    def test_object_delete_and_recreate_invalidates_old_generation(self):
        user = User.objects.create(username="delete-user", is_active=True)
        project = Project.objects.create(pk=501, name="delete-project")
        assign_perm("change_project", user, project)

        checker = ObjectPermissionChecker(user)
        checker.prefetch_perms([project])
        self.assertTrue(checker.has_perm("change_project", project))
        old_generation = self.policy.get_generation("default")

        with transaction.atomic():
            project.delete()
        self.assertGreater(self.policy.get_generation("default"), old_generation)

        recreated = Project.objects.create(pk=501, name="recreated-project")
        self.assertFalse(checker.has_perm("change_project", recreated))

    def test_late_prefetch_cannot_overwrite_the_new_generation(self):
        user = User.objects.create(username="late-prefetch-user", is_active=True)
        group = Group.objects.create(name="late-prefetch-group")
        user.groups.add(group)
        post = Post.objects.create(title="late-prefetch-post")
        assign_perm("change_post", group, post)

        query_done = threading.Event()
        release_publish = threading.Event()

        class BlockingChecker(ObjectPermissionChecker):
            def _publish_prefetch_entries(self, store, alias, generation, entries):
                query_done.set()
                if not release_publish.wait(timeout=10):
                    raise RuntimeError("timed out waiting to publish prefetch")
                return super()._publish_prefetch_entries(
                    store, alias, generation, entries
                )

        old_checker = BlockingChecker(user)
        errors = []

        def run_old_prefetch():
            try:
                with mock.patch.object(guardian_settings, "AUTO_PREFETCH", True):
                    old_checker._prefetch_cache()
            except Exception as exc:  # pragma: no cover - surfaced below
                errors.append(exc)
            finally:
                connections.close_all()

        thread = threading.Thread(target=run_old_prefetch)
        thread.start()
        self.assertTrue(query_done.wait(timeout=10))

        # Revoke and commit while the old prefetch is paused before publishing.
        with transaction.atomic():
            remove_perm("change_post", group, post)

        fresh_checker = ObjectPermissionChecker(user)
        with mock.patch.object(guardian_settings, "AUTO_PREFETCH", True):
            fresh_checker._prefetch_cache()
        current_generation = get_generation("default")

        release_publish.set()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])

        store = user._guardian_perms_cache
        self.assertTrue(store.is_prefetched("default", current_generation))
        self.assertFalse(
            any(
                isinstance(key, PermissionCacheKey)
                and key.database_alias == "default"
                and key.generation != current_generation
                for key in store
            )
        )
        self.assertFalse(fresh_checker.has_perm("change_post", post))

    def test_anonymous_superuser_proxy_and_non_integer_primary_keys(self):
        # AnonymousUser is resolved to guardian's database-backed user, so its
        # subject identity is that user's pk, not a process-local singleton.
        with mock.patch.object(guardian_settings, "ANONYMOUS_USER_CACHE_TTL", 0):
            anon_user = User.objects.get(username=guardian_settings.ANONYMOUS_USER_NAME)
            post = Post.objects.create(title="anonymous-post")
            assign_perm("change_post", anon_user, post)
            anon_checker = ObjectPermissionChecker(AnonymousUser())
            self.assertTrue(anon_checker.has_perm("change_post", post))

        # Superusers get every permission for the concrete content type in the
        # object's database, and remain exempt from AUTO_PREFETCH narrowing.
        superuser = User.objects.create(
            username="cache-superuser", is_active=True, is_superuser=True
        )
        expected = set(
            Permission.objects.filter(
                content_type=ContentType.objects.get_for_model(Post)
            ).values_list("codename", flat=True)
        )
        super_checker = ObjectPermissionChecker(superuser)
        self.assertEqual(set(super_checker.get_perms(post)), expected)

        # Proxy instances share their concrete model's content type.
        class ProxyPost(Post):
            class Meta:
                proxy = True
                app_label = "testapp"

        try:
            proxy = ProxyPost.objects.get(pk=post.pk)
            self.assertEqual(
                ObjectPermissionChecker(anon_user)
                .get_local_cache_key(proxy)
                .content_type_id,
                ContentType.objects.get_for_model(Post).pk,
            )
        finally:
            django_apps.all_models["testapp"].pop("proxypost", None)
            django_apps.clear_cache()

        # Character and UUID pks are normalised to strings, and still isolated
        # by alias when the same literal pk exists in both databases.
        char_default = CharPKModel.objects.create(char_pk="shared-key")
        char_tenant = CharPKModel.objects.using("tenant").create(char_pk="shared-key")
        assign_perm("change_charpkmodel", anon_user, char_default)
        key_default = ObjectPermissionChecker(anon_user).get_local_cache_key(char_default)
        key_tenant = ObjectPermissionChecker(anon_user).get_local_cache_key(char_tenant)
        self.assertEqual(key_default.object_pk, "shared-key")
        self.assertNotEqual(key_default, key_tenant)

        uuid_default = UUIDPKModel.objects.create()
        checker = ObjectPermissionChecker(anon_user)
        checker.prefetch_perms([uuid_default])
        self.assertEqual(checker.get_local_cache_key(uuid_default).object_pk, str(uuid_default.pk))

    def test_generation_reads_do_not_add_database_queries_for_memory_policy(self):
        user = User.objects.create(username="query-count-user", is_active=True)
        posts = [Post.objects.create(title=f"query-count-{i}") for i in range(3)]
        assign_perm("change_post", user, posts[0])

        ContentType.objects.clear_cache()
        ContentType.objects.get_for_model(Post)
        disabled = ObjectPermissionChecker(user)
        with CaptureQueriesContext(connection) as disabled_queries:
            disabled.prefetch_perms(posts)

        enabled = ObjectPermissionChecker(user)
        with CaptureQueriesContext(connection) as enabled_queries:
            enabled.prefetch_perms(posts)

        self.assertEqual(len(disabled_queries), len(enabled_queries))
        self.assertEqual(len(enabled_queries), 2)
