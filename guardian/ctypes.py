from typing import Any

from django.contrib.contenttypes.models import ContentType
from django.db import DatabaseError
from django.db.models import Model
from django.utils.module_loading import import_string

from guardian.conf import settings as guardian_settings


def get_content_type(obj: Model | type[Model]) -> Any:
    get_content_type_function = import_string(guardian_settings.GET_CONTENT_TYPE)
    return get_content_type_function(obj)


def get_default_content_type(obj: Model | type[Model]) -> ContentType:
    """Get content type for a given object using Django's content type framework.

    Parameters:
        obj (Model | type[Model]): Object for which content type is to be fetched.

    Returns:
        Content type for the given object.

    See Also:
        https://docs.djangoproject.com/en/5.1/ref/contrib/contenttypes/

    """
    using = getattr(getattr(obj, "_state", None), "db", None)
    manager = ContentType.objects.db_manager(using) if using else ContentType.objects
    return manager.get_for_model(obj, for_concrete_model=True)


def get_content_type_for_alias(obj: Model | type[Model], using: str | None = None) -> ContentType:
    """Resolve the content type that permission rows use in ``using``.

    ``get_content_type`` remains the extension point (for example polymorphic
    models may intentionally point at a base class).  This helper maps that
    logical content type onto the target database, because ContentType primary
    keys are database-local.  Proxy models are resolved by Django's
    ``get_for_model`` to their concrete content type.
    """

    ctype = get_content_type(obj)
    if not using:
        return ctype

    if getattr(getattr(ctype, "_state", None), "db", None) == using:
        return ctype

    try:
        return ContentType.objects.db_manager(using).get(app_label=ctype.app_label, model=ctype.model)
    except (ContentType.DoesNotExist, DatabaseError):
        # A database that has not been migrated with guardian content types
        # cannot hold permission rows for this object.  Returning the original
        # content type keeps read paths deterministic; the subsequent
        # permission query will simply find no rows.
        return ctype
