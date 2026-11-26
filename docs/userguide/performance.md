---
title: Performance
description: Performance implications and optimizations when using django-guardian.
---

# Performance Tuning

It is important to remember that by default `django-guardian` uses
generic foreign keys to retain relation with any Django model. For most
cases, it's probably good enough, however if we have a lot of queries
being spanned and our database seems to be choking it might be a good
choice to use *direct* foreign keys. Let's start with quick overview of
how generic solution work and then we will move on to the tuning part.

## Default, generic solution

`django-guardian` comes with two models:
`UserObjectPermission` and `GroupObjectPermission`. They both have
same, generic way of pointing to other models:

-   `content_type` field telling what table (model class) target
    permission references to (`ContentType` instance)
-   `object_pk` field storing value of target model instance primary key
-   `content_object` field being a `GenericForeignKey`. Actually, it is
    not a foreign key in standard, relational database meaning - it is
    simply a proxy that can retrieve proper model instance being
    targeted by two previous fields

!!! tip "See Also"
    [Django generic relations](https://docs.djangoproject.com/en/stable/ref/contrib/contenttypes/#generic-relations)

Let's consider following model:

``` python
class Project(models.Model):
    name = models.CharField(max_length=128, unique=True)
```

To add a *change_project* permission for *joe* user we would
use `api-shortcuts-assign` shortcut:

``` python
>>> from guardian.shortcuts import assign_perm
>>> project = Project.objects.get(name='Foobar')
>>> joe = User.objects.get(username='joe')
>>> assign_perm('change_project', joe, project)
```

What it really does is: create an instance of
`UserObjectPermission`. Something
similar to:

``` python
>>> content_type = ContentType.objects.get_for_model(Project)
>>> perm = Permission.objects.get(content_type__app_label='app',
...     codename='change_project')
>>> UserObjectPermission.objects.create(user=joe, content_type=content_type,
...     permission=perm, object_pk=project.pk)
```

As there are no real foreign keys pointing at the target model, this
solution might not be enough for all cases. For example, if we try to
build an issues tracking service and we'd like to be able to support
thousands of users and their project/tickets, object level permission
checks can be slow with this generic solution.

## Direct foreign keys

!!! abstract "Added in version 1.1"

To make our permission checks faster, we can use a direct foreign key.
It is straightforward to set up;
All we need to do is to declare two new models next to our `Project` model,
one for `User` and one for `Group` models:

``` python
from guardian.models import UserObjectPermissionBase
from guardian.models import GroupObjectPermissionBase

class Project(models.Model):
    name = models.CharField(max_length=128, unique=True)

class ProjectUserObjectPermission(UserObjectPermissionBase):
    content_object = models.ForeignKey(
        Project, on_delete=models.CASCADE, related_name='user_object_permissions'
    )

class ProjectGroupObjectPermission(GroupObjectPermissionBase):
    content_object = models.ForeignKey(
        Project, on_delete=models.CASCADE, related_name='group_object_permissions'
    )
```

!!! danger "Important"
    Name of the `ForeignKey` field is important and it should be
    `content_object` as underlying queries depends on it.

!!! warning "Reverse accessor clashes"
    If `content_object` points to the same model as the inherited `user`
    or `group` foreign key (e.g., you are assigning permissions on a custom
    User model), Django will raise a reverse accessor clash error. To fix
    this, set a unique `related_name` on the `content_object` field as
    shown in the example above.

From now on, `guardian` will figure out that `Project` model has direct
relation for user/group object permissions and will use those models. It
is also possible to use only user or only group-based direct relation,
however it is discouraged (it's not consistent and might be a quick
road to hell from the maintenance point of view, especially).

To temporarily disable the detection of this direct relation model, add
`enabled = False` to the object permission model classes. This is useful
to allow the ORM to create the tables for you and for you to migrate
data from the generic model tables before using the direct models.

!!! note
    By defining direct relation models we can also tweak that object
    permission model, i.e. by adding some fields.

## Prefetching permissions

!!! abstract "Added in version 1.4.3"

Naively looping through objects and checking permissions on each one
using `has_perms` results in a permissions lookup in the database for
each object. Large numbers of objects therefore produce large numbers of
database queries which can considerably slow down your app. To avoid
this, create an `ObjectPermissionChecker` and use its `prefetch_perms`
method before looping through the objects. This will do a single lookup
for all the objects and cache the results.

``` python
from guardian.core import ObjectPermissionChecker

joe = User.objects.get(username='joe')
projects = Project.objects.all()
checker = ObjectPermissionChecker(joe)

# Prefetch the permissions
checker.prefetch_perms(projects)

for project in projects:
    # No additional lookups needed to check permissions
    checker.has_perm('change_project', project)
```

## Multiple databases and cache invalidation

An `ObjectPermissionChecker` may be reused across several tenant databases.
Objects with the same primary key in two databases are different objects, so
the cache key always includes the database alias.  Reads use the object's
database (`.using(alias)`) for `Permission`, `ContentType`, group membership
and both generic and direct object-permission models.

This also applies to group permissions and `GUARDIAN_AUTO_PREFETCH`: the
subject-level prefetch store records which alias and generation it covers and
loads another alias on demand instead of reusing a default-database result.

Special subjects and keys:

- `AnonymousUser` is resolved to guardian's database-backed anonymous user, so
  the cache subject is that user model plus its primary key, not a
  process-global sentinel.  In a multi-database deployment make sure the
  anonymous user has the identity appropriate for each tenant, or pass the
  tenant's user instance explicitly instead of `AnonymousUser`.
- Active superusers short-circuit `has_perm()` to `True`.  `get_perms()` still
  reads every permission for the concrete content type from the object's
  database, and superusers are never narrowed by `AUTO_PREFETCH`.
- Proxy model instances resolve to their concrete model's `ContentType`, which
  is also how Django stores guardian permission rows by default.
- Integer, UUID, text and other primary keys are all normalised with
  `force_str()` inside the key.  The alias, content type and subject remain in
  the key, so equal string representations in other databases or models do not
  collide.

### Query counts

With generation tracking disabled (the default), query counts are unchanged:

| Read path | Queries |
| --- | --- |
| First single-object check | Same as before; two permission queries for an active user (user + group), plus content-type/model resolution |
| Repeated check for the same object and generation | 0 |
| `prefetch_perms()` for N user objects | 1 user-permission query + 1 group-permission query, plus one query per enabled direct permission model |
| `prefetch_perms()` for a group subject | 1 group-permission query, plus one query per enabled direct group model |
| `AUTO_PREFETCH`, user subject | 2 generic queries + one per direct model, once per alias/generation |
| `AUTO_PREFETCH`, group subject | 1 generic query + one per direct group model, once per alias/generation |

With an in-memory generation policy the counts above are unchanged; generation
lookups are process-local.  A generation reader backed by the database or a
remote cache adds its own reads: one when a read starts and one immediately
before a prefetch publishes, which is what lets a late prefetch detect that a
newer generation has won.  The exact cost is defined by the provider.  One
guardian test asserts that prefetching three `Post` objects remains 2 queries
with generation tracking enabled using the in-memory policy.

### Invalidating after commits

Configure `GUARDIAN_PERMISSION_CACHE_GENERATION` to make permission writes
publish a new generation.  Invalidation is registered with
`transaction.on_commit()`, so:

- a committed revoke makes old prefetch entries unreachable;
- a rolled-back revoke neither clears the cache nor publishes early;
- a prefetch that started in the old generation is dropped when it finishes;
- permission row changes, group membership changes and deletion/re-creation of
  a permissioned object all cross the same boundary.

Business callbacks run after commit, outside the database write lock.  Do not
perform generation publication synchronously from a signal receiver.

### Migration notes

No database migration is required.  The caches are in-process and their keys
changed from `(content_type_id, pk)` to a `PermissionCacheKey` containing the
alias, content type, PK, subject and generation.  Code that inspected the
private `_obj_perms_cache` keys should use `checker.get_local_cache_key(obj)`.
`_guardian_perms_cache` remains dict-compatible, and
`evict_obj_perms_cache()` continues to work.

If an application writes permission rows with raw SQL or with a bulk API that
does not send Django model signals, call
`guardian.cache.schedule_permission_cache_invalidation(alias)` in the same
transaction after the write.  The helper defers publication until commit.
